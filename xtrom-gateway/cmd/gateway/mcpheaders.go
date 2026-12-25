// MCP 2026-07-28 mirrors parts of the JSON-RPC body into HTTP headers (Streamable HTTP, SEP-2243) so intermediaries
// can route and meter without parsing bodies: Mcp-Method (the method), Mcp-Name (the tool, prompt or resource) and
// Mcp-Param-{name} (tool arguments a tool's schema marks with x-mcp-header).
//
// The gateway decides on the body. A server, load balancer or WAF behind it may act on the headers instead, so a
// request whose headers say something other than its body would be checked as one call and run as another. The
// spec makes servers reject a mismatch; the gateway does not rely on that: it refuses any mismatch itself, before
// deciding, with the spec's HeaderMismatch error. Missing headers are left to the server (nothing acts on a header
// that isn't there).
package main

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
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

// mcpHeaderMismatch returns why r's MCP headers disagree with msg, or "" when they agree (or are absent).
func mcpHeaderMismatch(h http.Header, msg rpcMsg) string {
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
	var params struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	_ = json.Unmarshal(msg.Params, &params)
	if v, present, ok := header("Mcp-Name"); present {
		named := msg.Method == "tools/call" || msg.Method == "prompts/get" || msg.Method == "resources/read"
		if !ok || (named && v != rpcTarget(msg)) || (!named && v != "") {
			return "Mcp-Name header does not match the request's target"
		}
	}
	var args map[string]any
	if len(params.Arguments) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(params.Arguments)))
		dec.UseNumber()
		_ = dec.Decode(&args)
	}
	for name := range h {
		if len(name) <= len(mcpParamPrefix) || !strings.EqualFold(name[:len(mcpParamPrefix)], mcpParamPrefix) {
			continue
		}
		v, _, ok := header(name)
		if !ok || msg.Method != "tools/call" || !paramHeaderMatches(args, name[len(mcpParamPrefix):], v) {
			return "an Mcp-Param header does not match the tool call's arguments"
		}
	}
	return ""
}

// paramHeaderMatches: the argument the header mirrors exists exactly once (names compare case-insensitively) and
// has the header's value under the spec's mirroring rules (string as-is, integer in decimal, boolean true/false).
func paramHeaderMatches(args map[string]any, name, v string) bool {
	var val any
	found := 0
	for k, a := range args {
		if strings.EqualFold(k, name) {
			val, found = a, found+1
		}
	}
	if found != 1 {
		return false
	}
	switch a := val.(type) {
	case string:
		return a == v
	case bool:
		return strconv.FormatBool(a) == v
	case json.Number:
		if n, err := a.Int64(); err == nil {
			m, err := strconv.ParseInt(v, 10, 64)
			return err == nil && m == n
		}
		f, err := a.Float64() // 5.0 is the integer 5
		if err != nil || f != math.Trunc(f) {
			return false
		}
		n, err := strconv.ParseInt(v, 10, 64)
		return err == nil && float64(n) == f
	}
	return false // null, object or array: never mirrored, so a header for it is a mismatch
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
