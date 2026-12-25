// MCP 2026-07-28 mirrors parts of the JSON-RPC body into HTTP headers (Streamable HTTP, SEP-2243) so intermediaries
// can route and meter without parsing bodies: Mcp-Method (the method), Mcp-Name (the tool, prompt or resource) and
// Mcp-Param-{name} (tool arguments a tool's schema marks with x-mcp-header). {name} is the annotation's value, not the
// argument's name: "target_region": {"x-mcp-header": "Region"} is mirrored as Mcp-Param-Region.
//
// The gateway decides on the body. A server, load balancer or WAF behind it may act on the headers instead, so a
// request whose headers say something other than its body would be checked as one call and run as another. Two
// defences, so neither the spec nor the server is relied on:
//   - inbound, any MCP header that disagrees with the body is refused before deciding, with the spec's
//     HeaderMismatch error. Missing headers are left to the server (nothing acts on a header that isn't there);
//   - outbound, the gateway never relays the client's MCP headers: it writes Mcp-Method, Mcp-Name and Mcp-Param-*
//     itself from the body it checked and the tool's schema as listed through it (mcpParams). An Mcp-Param header
//     the schema doesn't declare is dropped, not refused: the origin server reads none it didn't declare.
package main

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// rpcHeaderMismatch is the JSON-RPC error code MCP 2026-07-28 assigns to HeaderMismatch.
const rpcHeaderMismatch = -32020

const mcpParamPrefix = "Mcp-Param-"

// rcHeaderMismatch: a tool call whose MCP headers disagree with its body.
const rcHeaderMismatch = "mcp.header_mismatch"

// decodeMCPHeader undoes the spec's encoding of values that aren't safe header text: =?base64?<base64 UTF-8>?=.
func decodeMCPHeader(v string) (string, bool) {
	if !strings.HasPrefix(v, "=?base64?") || !strings.HasSuffix(v, "?=") || len(v) < len("=?base64??=") {
		return v, true
	}
	b, err := base64.StdEncoding.DecodeString(v[len("=?base64?") : len(v)-len("?=")])
	if err != nil {
		return "", false
	}
	return string(b), true
}

// mcpHeaderMismatch returns why r's MCP headers disagree with msg, or "" when they agree (or are absent). decl is
// the tool's x-mcp-header declarations (lower-case header name → argument); known=false when the gateway hasn't
// seen the tool listed, and then no Mcp-Param header is checked (none is relayed either).
func mcpHeaderMismatch(h http.Header, msg rpcMsg, decl map[string]string, known bool) string {
	header := func(name string) (string, bool, bool) { // value, present, decodable
		vs := h.Values(name)
		if len(vs) == 0 {
			return "", false, true
		}
		if len(vs) > 1 {
			return "", true, false // two values: which one a hop reads is anyone's guess
		}
		v, ok := decodeMCPHeader(vs[0])
		return v, true, ok
	}
	if v, present, ok := header("Mcp-Method"); present && (!ok || v != msg.Method) {
		return "Mcp-Method header does not match the request's method"
	}
	if v, present, ok := header("Mcp-Name"); present {
		named := msg.Method == "tools/call" || msg.Method == "prompts/get" || msg.Method == "resources/read"
		if !ok || (named && v != rpcTarget(msg)) || (!named && v != "") {
			return "Mcp-Name header does not match the request's target"
		}
	}
	var args map[string]any
	for name := range h {
		suffix, isParam := mcpParamSuffix(name)
		if !isParam {
			continue
		}
		v, _, ok := header(name)
		if !ok || msg.Method != "tools/call" {
			return "an Mcp-Param header does not match the tool call's arguments"
		}
		arg, declared := decl[strings.ToLower(suffix)]
		if !known || !declared {
			continue // never relayed: the gateway writes the Mcp-Param headers itself
		}
		if args == nil {
			args = callArgs(msg)
		}
		if !paramHeaderMatches(args, arg, v) {
			return "an Mcp-Param header does not match the tool call's arguments"
		}
	}
	return ""
}

// mcpParamSuffix returns {name} of an Mcp-Param-{name} header.
func mcpParamSuffix(header string) (string, bool) {
	if len(header) <= len(mcpParamPrefix) || !strings.EqualFold(header[:len(mcpParamPrefix)], mcpParamPrefix) {
		return "", false
	}
	return header[len(mcpParamPrefix):], true
}

// callArgs is a tools/call's arguments, numbers kept exact.
func callArgs(msg rpcMsg) map[string]any {
	var params struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	var args map[string]any
	if json.Unmarshal(msg.Params, &params) == nil && len(params.Arguments) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(params.Arguments)))
		dec.UseNumber()
		_ = dec.Decode(&args)
	}
	return args
}

// paramHeaderMatches: the declared argument is present and has the header's value under the spec's mirroring rules
// (string as-is, integer in decimal, boolean true/false). An absent argument with a header is a mismatch.
func paramHeaderMatches(args map[string]any, arg, v string) bool {
	val, present := args[arg]
	if !present {
		return false
	}
	switch a := val.(type) {
	case string:
		return a == v
	case bool:
		return strconv.FormatBool(a) == v
	case json.Number:
		n, ok := integral(a)
		if !ok {
			return a.String() == v
		}
		m, err := strconv.ParseInt(v, 10, 64)
		return err == nil && m == n
	}
	return false // null, object or array: never mirrored, so a header for it is a mismatch
}

// integral is n as an int64 when it is a whole number in range (5.0 is the integer 5).
func integral(n json.Number) (int64, bool) {
	if i, err := n.Int64(); err == nil {
		return i, true
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
		return 0, false
	}
	return int64(f), true
}

// mirroredParams is the Mcp-Param headers for a checked tools/call: one per declared argument present with a
// string, boolean or number value, named by its annotation (lower case; HTTP header names are case-insensitive).
func mirroredParams(decl map[string]string, args map[string]any) map[string]string {
	out := map[string]string{}
	for h, arg := range decl {
		switch a := args[arg].(type) {
		case string:
			out[h] = encodeMCPHeader(a)
		case bool:
			out[h] = strconv.FormatBool(a)
		case json.Number:
			if n, ok := integral(a); ok {
				out[h] = strconv.FormatInt(n, 10)
			} else {
				out[h] = a.String()
			}
		}
	}
	return out
}

// mcpParamMax bounds the x-mcp-header declarations kept per tool.
const mcpParamMax = 64

// mcpParams learns each tool's x-mcp-header declarations from the tools/list responses relayed through the gateway
// (whatever the tool-integrity mode). Bounded like tool integrity: maxTrackedTools names.
type mcpParams struct {
	mu    sync.Mutex
	tools map[string]map[string]string // tool → lower-case header name → argument
}

func newMCPParams() *mcpParams { return &mcpParams{tools: map[string]map[string]string{}} }

// observe records the declarations in one tools/list result message.
func (m *mcpParams) observe(msg []byte) {
	if m == nil {
		return
	}
	var r struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if json.Unmarshal(msg, &r) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range r.Result.Tools {
		if t.Name == "" {
			continue
		}
		if _, ok := m.tools[t.Name]; !ok && len(m.tools) >= maxTrackedTools {
			continue
		}
		m.tools[t.Name] = paramDeclarations(t.InputSchema.Properties)
	}
}

// lookup is tool's declarations, and whether the gateway has seen the tool listed.
func (m *mcpParams) lookup(tool string) (map[string]string, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.tools[tool]
	return d, ok
}

// paramDeclarations reads x-mcp-header from a tool's top-level properties. A schema that breaks the spec's rules
// (empty or non-token name, a name used twice ignoring case, or more than mcpParamMax) declares nothing: the spec
// has clients drop such a tool, so no compliant call to it carries these headers.
func paramDeclarations(props map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for arg, raw := range props {
		var p struct {
			Header *string `json:"x-mcp-header"`
		}
		if json.Unmarshal(raw, &p) != nil || p.Header == nil {
			continue
		}
		h := strings.ToLower(*p.Header)
		if !httpToken(h) || len(out) >= mcpParamMax {
			return map[string]string{}
		}
		if _, dup := out[h]; dup {
			return map[string]string{}
		}
		out[h] = arg
	}
	return out
}

// httpToken: RFC 9110 token (1*tchar).
func httpToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// rpcTarget is what Mcp-Name names for msg: the tool or prompt, or the resource's URI ("" for other methods).
func rpcTarget(msg rpcMsg) string {
	var p struct {
		Name string `json:"name"`
		URI  string `json:"uri"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	switch msg.Method {
	case "tools/call", "prompts/get":
		return p.Name
	case "resources/read":
		return p.URI
	}
	return ""
}

// encodeMCPHeader writes a value as safe header text: as-is when it is printable ASCII without leading or trailing
// space, otherwise =?base64?<base64 UTF-8>?=.
func encodeMCPHeader(v string) string {
	safe := v == strings.TrimSpace(v) && !strings.HasPrefix(v, "=?base64?")
	for i := 0; safe && i < len(v); i++ {
		safe = v[i] >= 0x20 && v[i] < 0x7f
	}
	if safe {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}
