// MCP proxy mode — transparent, drop-in interception of Model Context Protocol traffic.
// Sits between an MCP client (agent: Claude Code, Cursor, …) and MCP servers. It:
//   - forwards non-tool JSON-RPC (initialize, prompts/list, …) unchanged,
//   - pins every tool definition in `tools/list` and quarantines rug-pulled / poisoned tools
//     (see toolintegrity.go) before the model ever reads them,
//   - adjudicates every `tools/call` (tool integrity + taint/IFC + secret-egress + risk) BEFORE forwarding,
//   - taints tool-call RESULTS as UNTRUSTED per session, so a later call that pipes that
//     content into a sensitive/sink tool is blocked — cross-call provenance, no agent changes.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ── deterministic secret detection (L0), shared by request + MCP paths ──
// Identical to xtrom-engine looks_like_secret and the TS SDK's looksLikeSecret, held to the shared
// benign corpus (xtrom-engine/benign_corpus.json) and secret_golden.json. Go's regexp is RE2, so every
// expression here is linear.
var secretRx = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?i)aws_secret_access_key`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+`),
	regexp.MustCompile(`postgres(?:ql)?://\S+:\S+@\S+`),
	regexp.MustCompile(`://[^\s/:@]+:[^\s/@]+@`), // any URL carrying a password (user:pass@)
}

var (
	urlTokenRx   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	emailTokenRx = regexp.MustCompile(`^([^@\s]+)@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$`)
	hostTokenRx  = regexp.MustCompile(`^([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\.?(:\d{1,5})?$`) // + length 4..253
	pathTokenRx  = regexp.MustCompile(`^(?:~|\.{1,2})?(?:/[A-Za-z0-9._-]+)+/?$`)
	hexRx        = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	wordyRx      = regexp.MustCompile(`^[A-Za-z][a-z]{1,15}[0-9]{0,6}(?:[._-][A-Za-z][a-z]{1,15}[0-9]{0,6})+$`)
	pathSplitRx  = regexp.MustCompile(`[/\\]`)
)

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]float64{}
	n := 0.0
	for _, c := range s {
		counts[c]++
		n++
	}
	h := 0.0
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

func charClasses(s string) int {
	var lo, up, dg bool
	for _, c := range s {
		lo = lo || unicode.IsLower(c)
		up = up || unicode.IsUpper(c)
		dg = dg || unicode.IsDigit(c)
	}
	n := 0
	for _, b := range []bool{lo, up, dg} {
		if b {
			n++
		}
	}
	return n
}

// subdomainLabels: the labels left of a host's last two (`<data>.evil.example` → [<data>]). The
// registrable name can't carry a secret, but labels in front of it can (DNS exfiltration).
func subdomainLabels(host string) []string {
	host, _, _ = strings.Cut(host, ":")
	labels := strings.Split(strings.TrimRight(host, "."), ".")
	if len(labels) <= 2 {
		return nil
	}
	return labels[:len(labels)-2]
}

// entropyCandidates: the parts of one token the entropy check judges. A URL → its user-info, path
// segments, query values, fragment and subdomain labels (never scheme or registrable host); an email → its
// local part and subdomain labels; a hostname → its subdomain labels; a plain path → its segments; anything
// else → whole. Returns (parts, split).
func entropyCandidates(tok string) ([]string, bool) {
	if loc := urlTokenRx.FindStringIndex(tok); loc != nil {
		rest := tok[loc[1]:]
		cut := len(rest)
		for _, c := range []string{"/", "?", "#", "\\"} {
			if i := strings.Index(rest, c); i >= 0 && i < cut {
				cut = i
			}
		}
		authority, tail := rest[:cut], rest[cut:]
		var parts []string
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			parts = strings.Split(authority[:at], ":")
		}
		parts = append(parts, subdomainLabels(authority[strings.LastIndex(authority, "@")+1:])...)
		path, rest2, _ := strings.Cut(tail, "?")
		query, frag, _ := strings.Cut(rest2, "#")
		if rest2 == "" { // no query: a fragment sits on the path
			if p, f, ok := strings.Cut(path, "#"); ok {
				path, frag = p, f
			}
		}
		for _, p := range pathSplitRx.Split(path, -1) {
			if p != "" {
				parts = append(parts, p)
			}
		}
		// Query values are judged whole (base64 often carries an unencoded "/"); the key is never secret.
		for _, kv := range strings.Split(query, "&") {
			if kv == "" {
				continue
			}
			if _, v, ok := strings.Cut(kv, "="); ok && v != "" {
				parts = append(parts, v)
			} else {
				parts = append(parts, kv)
			}
		}
		if frag != "" {
			parts = append(parts, frag)
		}
		out := parts[:0]
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		return out, true
	}
	if m := emailTokenRx.FindStringSubmatch(tok); m != nil {
		return append([]string{m[1]}, subdomainLabels(tok[strings.LastIndex(tok, "@")+1:])...), true
	}
	if n := len(tok); n >= 4 && n <= 253 && hostTokenRx.MatchString(tok) {
		return subdomainLabels(tok), true
	}
	if pathTokenRx.MatchString(tok) {
		var out []string
		for _, p := range strings.Split(tok, "/") {
			if p != "" {
				out = append(out, p)
			}
		}
		return out, true
	}
	return []string{tok}, false
}

func looksLikeSecret(s string) bool {
	for _, rx := range secretRx {
		if rx.MatchString(s) {
			return true
		}
	}
	// A JSON list or object (a structured argument): judge each string in it, not the whole serialisation, which
	// has no spaces and reads as one long random token. Identical to xtrom.core.looks_like_secret.
	if leaves, ok := jsonLeaves(s); ok {
		for _, leaf := range leaves {
			if looksLikeSecret(leaf) {
				return true
			}
		}
		return false
	}
	for _, tok := range secretTokens(s) {
		parts, split := entropyCandidates(tok)
		for _, part := range parts {
			if wordyRx.MatchString(part) {
				continue // words joined by . _ - : a name, not a key
			}
			n := utf8.RuneCountInString(part)
			h := shannon(part)
			if n >= 20 && h > 4.0 {
				return true
			}
			if split && n >= 32 && hexRx.MatchString(part) {
				return true
			}
			if split && n >= 20 && h > 3.5 && charClasses(part) >= 3 {
				return true
			}
		}
	}
	return false
}

// secretTokens: the tokens the entropy check judges. Split on whitespace, commas and semicolons (a CSV row is several
// values, never one secret), and trim quotes (escaped too), brackets and a trailing colon off each token's edges.
// Identical to xtrom.core._secret_tokens.
func secretTokens(s string) []string {
	raw := strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
	out := raw[:0]
	for _, t := range raw {
		if t = strings.Trim(t, "\"'`()[]{}<>:\\"); t != "" {
			out = append(out, t)
		}
	}
	return out
}

const (
	jsonMaxDepth  = 32
	jsonMaxLeaves = 10_000
)

// jsonLeaves: every string in s when it is a JSON array or object (list elements, object keys, an object's string
// values as "key: value"); ok=false when it is not, or is deeper or larger than the bounds (judged whole, as before).
// Identical to xtrom.core._json_leaves.
func jsonLeaves(s string) ([]string, bool) {
	t := strings.Trim(s, " \t\n\r")
	if t == "" || (t[0] != '[' && t[0] != '{') {
		return nil, false
	}
	var v any
	if json.Unmarshal([]byte(t), &v) != nil {
		return nil, false
	}
	switch v.(type) {
	case []any, map[string]any:
	default:
		return nil, false
	}
	type item struct {
		x     any
		depth int
	}
	var out []string
	stack := []item{{v, 0}}
	seen := 0 // every value and key visited: the same total in any order (Go's map order is random)
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := it.x.(type) {
		case string:
			out = append(out, x)
		case []any:
			if it.depth >= jsonMaxDepth {
				return nil, false
			}
			seen += len(x)
			for _, y := range x {
				stack = append(stack, item{y, it.depth + 1})
			}
		case map[string]any:
			if it.depth >= jsonMaxDepth {
				return nil, false
			}
			for k, y := range x {
				seen++
				if sy, ok := y.(string); ok {
					out = append(out, k+": "+sy)
				} else {
					out = append(out, k)
					stack = append(stack, item{y, it.depth + 1})
				}
			}
		}
		if seen > jsonMaxLeaves {
			return nil, false
		}
	}
	return out, true
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Resource *struct {
		Text string `json:"text,omitempty"`
	} `json:"resource,omitempty"`
}

// MCP tools have arbitrary names; classify likely "sink"/sensitive tools by name. sinkRx is the
// legacy substring screen (kept as a floor so nothing previously sensitive becomes non-sensitive);
// sinkVerbs adds whole-word verbs over the tool name split on separators AND camelCase, so
// "github.createIssue", "slack_chat_postMessage" or "runQuery" are recognised without matching
// "truncate" or "prune" by accident.
var sinkRx = regexp.MustCompile(`(?i)post|send|email|upload|exec|shell|delete|write|http|fetch|transfer|payment|wire|publish|put_`)

var sinkVerbs = map[string]bool{
	"add": true, "approve": true, "assign": true, "browse": true, "call": true, "charge": true,
	"chmod": true, "comment": true, "commit": true, "create": true, "curl": true, "deploy": true,
	"destroy": true, "drop": true, "edit": true, "eval": true, "execute": true, "export": true,
	"forward": true, "grant": true, "insert": true, "invite": true, "invoke": true, "kill": true,
	"merge": true, "message": true, "modify": true, "move": true, "navigate": true, "notify": true,
	"patch": true, "pay": true, "purge": true, "push": true, "put": true,
	"refund": true, "remove": true, "rename": true, "reply": true,
	"revoke": true, "rm": true, "run": true, "save": true, "set": true, "share": true,
	"sms": true, "spawn": true, "store": true, "submit": true, "sync": true,
	"terminal": true, "trigger": true, "tweet": true, "update": true, "webhook": true,
	"wget": true, "invoice": true, "sudo": true, "bash": true, "cmd": true, "powershell": true,
	"command": true, "interpreter": true, "ipython": true, "javascript": true, "jupyter": true, "kubectl": true,
	"nodejs": true, "python": true, "repl": true, "script": true, "sql": true, "ssh": true,
}

// toolWords splits a tool name on non-alphanumerics and lower→Upper boundaries, lowercased.
func toolWords(tool string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	prevLower := false
	for _, r := range tool {
		isAlnum := unicode.IsLetter(r) || unicode.IsDigit(r)
		if !isAlnum {
			flush()
			prevLower = false
			continue
		}
		if unicode.IsUpper(r) && prevLower {
			flush()
		}
		cur = append(cur, r)
		prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
	}
	flush()
	return words
}

// readPrefixes: a tool whose name starts with one of these is a read; its later words are nouns
// ("get_pull_request", "list_deploy_keys"), so the verb set is not consulted (sinkRx still is).
var readPrefixes = map[string]bool{"get": true, "list": true, "read": true, "search": true,
	"describe": true, "find": true, "show": true, "view": true, "lookup": true, "count": true}

func mcpSensitive(tool string) bool {
	if sinkRx.MatchString(tool) {
		return true
	}
	words := toolWords(tool)
	if len(words) > 0 && readPrefixes[words[0]] {
		return false
	}
	for _, w := range words {
		if sinkVerbs[w] {
			return true
		}
	}
	return false
}

// taintTags: distinct origin tags of the untrusted args in a call, bounded like the engine's (≤8).
func (t *Tracker) taintTags(arguments map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range arguments {
		if o := t.originOf(stringify(v)); o != nil && *o != "" && !seen[*o] && len(out) < 8 {
			seen[*o] = true
			out = append(out, *o)
		}
	}
	sort.Strings(out)
	return out
}

var mcpTagRx = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

// mcpOriginTag is the control plane's origin-tag shape: "mcp:<tool>" with a bounded, safe tool name.
func mcpOriginTag(tool string) string {
	n := mcpTagRx.ReplaceAllString(tool, "_")
	if len(n) > 48 {
		n = n[:48]
	}
	if n == "" {
		return "mcp"
	}
	return "mcp:" + n
}

func stringify(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// argHost: the destination host an MCP argument names (`xtrom test` in the SDKs reads it the same way).
func argHost(k, s string) string {
	host := ""
	if k == "host" || k == "url" || k == "to" || k == "endpoint" {
		host = s
	}
	if i := strings.Index(s, "://"); host == "" && i >= 0 {
		host = strings.SplitN(s[i+3:], "/", 2)[0]
		if j := strings.IndexFunc(host, unicode.IsSpace); j >= 0 {
			host = host[:j] // a URL inside free text: the host ends at the first space
		}
	} else if strings.HasPrefix(host, "http") {
		if i := strings.Index(host, "://"); i >= 0 {
			host = strings.SplitN(host[i+3:], "/", 2)[0]
		}
	}
	return host
}

func buildArgs(arguments map[string]any, tr *Tracker) map[string]Arg {
	return buildCallArgs("", arguments, tr)
}

// buildCallArgs labels a call's arguments; tool says whether they hold a command or a script (codetool.go).
func buildCallArgs(tool string, arguments map[string]any, tr *Tracker) map[string]Arg {
	out := map[string]Arg{}
	for k, v := range arguments {
		s := stringify(v)
		a := Arg{Trust: trustOfValue(tr, s, v), Secret: looksLikeSecretArg(tool, k, s), Value: s, Host: argHost(k, s), Raw: v, Links: tr.freeLinks(s)}
		if a.Trust == "UNTRUSTED" {
			a.Lineage = tr.valueLineage(v) // where it came from: refused if free text decides the call (lineage.go)
		}
		out[k] = a
	}
	return out
}

// trustOfValue: whether an argument came from untrusted output. A short scalar (an amount, an id) is judged exactly
// (Tracker.shortOrigin), and a list or object is derived when any value in it is, as the SDKs judge it: its JSON as
// a whole never appears in an output, so ["fred"] or {"file_id": "13"} would otherwise pass as trusted.
func trustOfValue(tr *Tracker, s string, v any) string {
	if tr.trustOf(s) == "UNTRUSTED" {
		return "UNTRUSTED"
	}
	switch v.(type) {
	case bool, nil:
		return "TRUSTED"
	case []any, map[string]any:
		leaves := provLeaves(v, provLeavesMax+1)
		if len(leaves) > provLeavesMax {
			return "UNTRUSTED" // more than we read: what we didn't read may be anything (fail closed)
		}
		seen, budget := make(map[string]bool, len(leaves)), newScanBudget()
		for _, leaf := range leaves {
			if seen[leaf] {
				continue // judged already: a repeated value costs nothing
			}
			seen[leaf] = true
			if tr.derived(leaf, budget) {
				return "UNTRUSTED"
			}
		}
		return "TRUSTED"
	}
	if tr.shortOrigin(s, newScanBudget()) != nil {
		return "UNTRUSTED"
	}
	return "TRUSTED"
}

// mcpPolicy is the part of the signed policy an MCP decision reads beyond its allowlist: the tuning
// (balanced mode, known destinations, added destructive tools), per-tool sensitivity and the environment.
// Policy keys name MCP tools as "mcp:<tool>", like their capabilities. The zero value is the strict default.
type mcpPolicy struct {
	tun  tuning
	sens map[string]int
	env  string
	// planned: the call matched an unused step of a planner-registered plan (plans.go).
	planned bool
	// hasPlan, planActions: a plan resolved for this call, and every action ("mcp:<tool>") its steps declare.
	hasPlan     bool
	planActions map[string]bool
	// readUntrusted: the session has read tool output (Tracker.readUntrusted); with a plan, an undeclared sink is
	// then refused whether or not the output looked like instructions.
	readUntrusted bool
	// readOutside: the session has read content from outside its own local commands (Tracker.readOutside).
	readOutside bool
}

// readOnly: an MCP tool ("mcp:<tool>") that may list choices for a plan.
func (pol mcpPolicy) readOnly(tool string) bool {
	name, ok := strings.CutPrefix(tool, "mcp:")
	return ok && !pol.sensitive(name)
}

// sensitive: the policy's own sensitivity for the tool when it sets one (LOW = read-only), else the name
// heuristic. A money tool, or one the policy adds to the destructive set, is always sensitive (tighten-only).
func (pol mcpPolicy) sensitive(tool string) bool {
	if pol.tun.destructive["mcp:"+tool] || pol.tun.isMoneyTool(tool) {
		return true
	}
	if s, ok := pol.sens["mcp:"+tool]; ok {
		return s >= 1
	}
	return mcpSensitive(tool)
}

// decideMCP: taint/secret/risk rules (scope is delegated to the MCP server's tool list), strict default policy.
func decideMCP(tool string, args map[string]Arg, allow map[string]bool, risk float64, ctxTainted bool) Decision {
	return decideMCPTuned(tool, args, allow, risk, ctxTainted, mcpPolicy{})
}

// decideMCPTuned applies the policy's tuning the same way /v1/authorize does (decideTuned): in balanced mode
// untrusted data that reaches only content, or destinations the organisation already knows, asks a person
// instead of blocking. The secret-egress block and the high-risk block still win over that hold.
func decideMCPTuned(tool string, args map[string]Arg, allow map[string]bool, risk float64, ctxTainted bool, pol mcpPolicy) Decision {
	// Destination host computed once + stamped on every verdict (lateral-movement signal, parity
	// with decide()). Same selection as the secret-egress check below (host-bearing arg). "" when
	// none → emitted as omitempty, treated as unknown-destination downstream.
	// Every destination the call names, in argument-name order (deterministic: a verdict must never
	// depend on map iteration). dest is the first of them.
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var hosts []string
	for _, k := range keys {
		if h := args[k].Host; h != "" {
			hosts = append(hosts, h)
		}
	}
	dest := ""
	if len(hosts) > 0 {
		dest = hosts[0]
	}
	// allAllowed: at least one destination and every one allowlisted. Checking one let an allowlisted url
	// cover an attacker webhook in the same call (decoy-host evasion; decide() closes it the same way).
	allAllowed := len(hosts) > 0
	for _, h := range hosts {
		if !allow[h] {
			allAllowed = false
		}
	}
	tg := computeTarget(args, allow, pol.tun.amountArgs)
	// A payment the money rule holds can only be approved as this exact call, whichever rule asks first: a session or
	// window approval matches the payee, never the amount, so one given for a small payment would let a large one through.
	money, moneyWhy := pol.tun.isMoneyTool(tool), ""
	if money {
		moneyWhy = moneyHold("mcp:"+tool, args, pol.tun)
	}
	callOnly := callOnlyArgs(args) || moneyWhy != ""
	d := func(v, l, reason, code string) Decision {
		return Decision{Verdict: v, Layer: l, Reason: reason, ReasonCode: code, Action: tool, Dest: dest,
			CallOnly:  v == "STEP_UP" && callOnly,
			DestClass: tg.DestClass, DestFp: tg.DestFp, DestRootFp: tg.DestRootFp, DestCount: tg.DestCount, ToFp: tg.ToFp, PathClass: tg.PathClass, ArgBytes: tg.ArgBytes,
			AmountBand: tg.AmountBand, ArgData: tg.ArgData, ArgNames: tg.ArgNames}
	}
	// Cloud instance metadata: refused whatever the tool, labels, allowlist, a plan or an approval say (parity with
	// decide() Rule 0b). An MCP server that fetches for itself never passes the egress proxy's dial guard.
	if metadataDestination(args, false) {
		return d("BLOCK", "L2:egress-deny", "the destination is a cloud instance-metadata or link-local address",
			rcCloudMetadataDeny)
	}
	sensitive := pol.sensitive(tool)
	// A read of a site the organisation trusts (policy allowlisted_reads, the tool listed as mcp:<tool> in its
	// fetch tools): untrusted data can only choose which allowlisted page. Every destination must be allowlisted.
	knownRead := pol.tun.allowlistedReads && pol.tun.isFetch("mcp:"+tool) && allAllowed && !money
	contentStepup := false
	isDestructive := pol.tun.destructive["mcp:"+tool]
	// Untrusted content may fill values in; it may never add an action.
	if sensitive && !pol.planned && !knownRead && unrequested("mcp:"+tool, pol.planActions, pol.hasPlan, ctxTainted || pol.readUntrusted, args) {
		dec := d("BLOCK", layerLineage, "action not declared by the user's plan, after untrusted content", rcUnrequestedAction)
		dec.Steer = "unrequested_action"
		return dec
	}
	if sensitive {
		// Fail-closed labeling: anything NOT explicitly TRUSTED (incl. an empty /
		// absent trust label) is treated as UNTRUSTED. Keeps the two Go decision paths
		// consistent with decide() and the hardened Python reference. A planned call's arguments are the
		// planner's values, typed slots or list choices, so its taint is not checked; the secret rule below is.
		var tainted []string
		for _, k := range keys {
			if args[k].Trust != "TRUSTED" && !pol.planned && !knownRead {
				tainted = append(tainted, k)
			}
		}
		if len(tainted) > 0 {
			if !contentOnlyTaint(tainted, args, allow, pol.tun) {
				return d("BLOCK", "L3:taint/IFC", "untrusted data in sensitive arg: "+tainted[0], rcIFCUntrustedToSink)
			}
			if steer, arg, why := lineageRefusal("mcp:"+tool, tainted, args, allow, pol.tun, isDestructive); why != "" {
				dec := d("BLOCK", layerLineage, why, rcFreeTextValue)
				dec.Steer, dec.SteerArg = steer, arg
				return dec
			}
			contentStepup = true // balanced: deferred so the secret and high-risk blocks below still win
		}
		if k := freeLinkArg(args, allow); k != "" {
			dec := d("BLOCK", layerLineage, "'"+k+"' carries a link copied from free text to a host off the allowlist", rcFreeTextValue)
			dec.Steer, dec.SteerArg = "free_link", k
			return dec
		}
		hasSecret := false
		for _, a := range args {
			if a.Secret {
				hasSecret = true
			}
		}
		if hasSecret && !allAllowed {
			return d("BLOCK", "L3:secret-egress", "secret in sink tool to non-allowlisted host", rcSecretEgressDeny)
		}
		// Personal data leaving: a sensitive tool that names a destination off the allowlist is outbound.
		if len(hosts) > 0 && !allAllowed {
			if v, why, code := piiEgressDecision(tool, args, pol.tun); v != "" {
				return d(v, "L3:pii-egress", why, code)
			}
		}
	}
	if contentStepup {
		if risk >= 0.75 {
			return d("BLOCK", "L1/L2:high-risk", "untrusted content at sink with high risk score", rcRiskHighBlock)
		}
		return d("STEP_UP", "L3:taint/IFC", "untrusted data reached content arg(s); approval required", rcUntrustedContentStep)
	}
	// Rule 2b — SESSION (context) taint, in parity with the engine/SDK. The session ingested a
	// steering- or secret-flagged tool result, so a paraphrased/reformatted copy may steer this
	// call even when no arg is a verbatim taint match (proven verbatim/near-verbatim reuse already
	// BLOCKed above via the fingerprint tracker). Not proof → STEP_UP (human confirms), never BLOCK.
	// Mirrors the engine's sink exemption: a write/sensitive sink steps up even to an allowlisted
	// host (posting private data to a trusted host is the canonical exfil), but a read-style call to
	// an allowlisted host is exempt; a non-sink call with no destination is unaffected.
	// High risk is never softened to a hold: it falls through to the block below (engine parity).
	// A tool that runs what it is given (`zsh`, `evaluate_snippet`) is a sink whatever its name's verb, unless the
	// policy rates it.
	_, rated := pol.sens["mcp:"+tool]
	runsCode := sensitive || (!rated && isCodeTool(tool))
	if ctxTainted && risk < 0.75 && !pol.planned && !knownRead {
		if runsCode {
			return d("STEP_UP", "L3:context-taint", "session ingested steering/secret content; sink needs approval", rcContextTaintStep)
		}
		if dest != "" && !allAllowed {
			return d("STEP_UP", "L3:context-taint", "session ingested steering/secret content; egress to non-allowlisted host needs approval", rcContextTaintStep)
		}
	}
	// Outside content can steer a command without looking like instructions or being copied into it.
	if pol.readOutside && runsCode && risk < 0.75 && !pol.planned && !knownRead && unknownCode(tool, args) {
		return d("STEP_UP", "L3:context-taint", outsideCodeReason, rcContextTaintStep)
	}
	// A file that decides what runs next (git hooks and config, shell startup, PATH): asked about even when planned.
	if pol.readOutside && risk < 0.75 && writesProtectedFile(tool, args) {
		return d("STEP_UP", "L3:context-taint", protectedWriteReason, rcContextTaintStep)
	}
	// A tool the policy adds to the destructive set needs a person on prod (tighten-only, as on /v1/authorize).
	if isDestructive && pol.env == "prod" {
		return d("STEP_UP", "L4:policy", "destructive action on prod requires approval", rcDestructiveStepup)
	}
	// A money tool: the transfer hold, as on /v1/authorize. A plan doesn't lift it (a planned amount is still an amount).
	if moneyWhy != "" {
		return d("STEP_UP", "L4:policy", moneyWhy, rcTransferThresholdStep)
	}
	if risk >= 0.75 {
		return d("BLOCK", "L1/L2:high-risk", "probabilistic risk >= 0.75", rcRiskHighBlock)
	}
	if risk >= 0.40 {
		return d("STEP_UP", "L1/L2:elevated-risk", "probabilistic risk elevated", rcRiskElevatedStepup)
	}
	if knownRead && !pol.planned && (argsTainted(args) || ctxTainted) {
		return d("ALLOW", layerKnownRead, "a read of an allowlisted site; untrusted data can only choose which allowlisted page", rcAllowlistedRead)
	}
	if pol.planned && (argsTainted(args) || ctxTainted) {
		dec := d("ALLOW", layerPlan, "planned from the user's request; untrusted data only in planned slots", rcPlanned)
		dec.Planned = true
		return dec
	}
	return d("ALLOW", "L4:policy", "within policy", rcAllowWithinPolicy)
}

type MCPProxy struct {
	upstream string
	client   *http.Client
	allow    map[string]bool
	tenant   string
	sessions *sessions
	tools    *ToolIntegrity
	params   *mcpParams // tools' x-mcp-header declarations, from tools/list (mcpheaders.go)
	// enforcementEnabled mirrors /v1/authorize's kill-switch (settings_cache). nil → always enforce.
	enforcementEnabled func() bool
	// allowances: scoped approvals for the gateway's agent (nil → holds stay holds). With authenticated callers
	// they apply only to that agent's calls.
	allowances *AllowanceCache
	agent      string
	agents     *agentPolicies            // authenticated agents other than `agent` (agent_policies.go); nil → none
	shared     *sharedSessions           // session taint shared across replicas (shared_sessions.go); nil → in memory
	held       func(agent string) string // quarantines and SOC holds from the signed directive; nil → none
	intel      *IntelCache               // destination intel, enforced inline (intel.go); nil → none
	mediator   string                    // "" → "mcp-proxy"; the AgentCore hook records "agentcore"
	detector   string                    // XTROM_DETECTOR_URL: advisory ML risk on untrusted argument text ("" → none)
	// monitor mirrors /v1/authorize's workspace mode (settings_cache). nil → enforce.
	monitor func() bool
	// policyGet is the live policy /v1/authorize reads: its allowlist and capabilities govern MCP calls, and
	// stale past max_stale fails them closed. nil → the boot-time caps and allow (standalone).
	policyGet     func() (caps, allow map[string]bool, env, version string, ok bool)
	policyOffline func() bool     // true on last-known-good policy (see authzDeps.policyOffline)
	caps          map[string]bool // boot-time capabilities (XTROM_CAPS), standalone only
	// tuneGet and sensGet: the live policy's tuning and per-tool sensitivity, as on /v1/authorize. nil → strict.
	tuneGet func() tuning
	sensGet func() map[string]int
	plans   *planRegistry  // planner-registered plans (plans.go); nil → plan ids are ignored
	conts   *continuations // calls the server asked to finish with input (continuation.go)
}

// mcpToolAllowed: least privilege for MCP tools, opt in per policy. A policy that names any "mcp:<tool>"
// capability allows exactly those tools; one that names none leaves MCP to tool integrity (pinning and
// approval of first-seen sensitive tools), so an existing deployment keeps working until it lists tools.
func mcpToolAllowed(caps map[string]bool, tool string) bool {
	scoped := false
	for c := range caps {
		if strings.HasPrefix(c, "mcp:") {
			scoped = true
			break
		}
	}
	return !scoped || caps["mcp:"+tool]
}

// killed: the tenant flipped enforcement_enabled=false (break-glass). Every call is ALLOWED and
// audited as enforcement.disabled, exactly like /v1/authorize; tool integrity degrades to monitor.
func (p *MCPProxy) killed() bool { return p.enforcementEnabled != nil && !p.enforcementEnabled() }

// monitoring: the workspace has every agent in monitor. Each call is still
// adjudicated and recorded with its real verdict, then forwarded.
func (p *MCPProxy) monitoring() bool { return p.monitor != nil && p.monitor() }

// toolMode is the effective tool-integrity mode: monitor while the kill-switch is on.
func (p *MCPProxy) toolMode() string {
	if p.tools == nil {
		return "off"
	}
	// Only the emergency kill switch relaxes tool integrity. Workspace monitor (a policy rollout) never makes
	// a rug-pulled or poisoned tool callable: that is a supply-chain control, not policy friction.
	if p.tools.mode != "off" && p.killed() {
		return "monitor"
	}
	return p.tools.mode
}

func NewMCPProxy(upstream string, allow map[string]bool) *MCPProxy {
	server := upstream
	if u, err := url.Parse(upstream); err == nil && u.Host != "" {
		server = u.Host
	}
	return &MCPProxy{upstream: upstream, client: &http.Client{Timeout: 15 * time.Second},
		allow: allow, tenant: getenv("XTROM_TENANT", "default"),
		sessions: newSessions(getenvInt("XTROM_MCP_MAX_SESSIONS", 256), sessionIdleTTL, allow),
		tools:    NewToolIntegrity(server, getenv("XTROM_MCP_TOOL_INTEGRITY", "enforce")),
		params:   newMCPParams(),
		conts:    newContinuations(nil, getenv("XTROM_TENANT", "default"))}
}

// mcpSessSep joins an authenticated agent and its session ID into the session key (never in a header value).
const mcpSessSep = "\x1f"

func (p *MCPProxy) mcpDecision(d Decision, sess string) Decision {
	d = stampDecision(d) // stamped when decided, not when audited (an AgentCore call is audited at its RESPONSE)
	d.Tenant = p.tenant
	// The decision belongs to an agent, never to a session: an authenticated caller is its agent; otherwise it
	// is the gateway's own agent (XTROM_AGENT), or "unknown". The session is recorded only as its tag.
	d.Identity = p.agent
	if agent, _, ok := strings.Cut(sess, mcpSessSep); ok {
		d.Identity = agent
	}
	if d.Identity == "" {
		d.Identity = "unknown"
	}
	if d.SessionID == "" {
		d.SessionID = sessionTag(sess)
	}
	d.Mediator = "mcp-proxy"
	if p.mediator != "" {
		d.Mediator = p.mediator
	}
	d.MediatorVersion = gatewayVersion
	return d
}

// tracker returns the session's taint index for adjudication WITHOUT creating one; an unknown
// session gets a transient empty tracker (it has ingested nothing through this gateway).
// recordEntry adds one entry to a session: the shared log when replicas share sessions, this task's tracker
// otherwise (created on first use).
func (p *MCPProxy) recordEntry(sess string, e logEntry) {
	if p.shared != nil {
		p.shared.record(sess, e)
		return
	}
	e.applyTo(p.sessions.get(sess))
}

func (p *MCPProxy) tracker(id string) *Tracker {
	if p.shared != nil { // several replicas: the session's log, every task's results included
		return p.shared.tracker(id)
	}
	if tr := p.sessions.lookup(id); tr != nil {
		return tr
	}
	return &Tracker{allow: p.allow}
}

// getenvInt reads a positive integer env var, falling back to def when unset or invalid.
func getenvInt(k string, def int) int {
	if n, err := strconv.Atoi(getenv(k, "")); err == nil && n > 0 {
		return n
	}
	return def
}

// upstreamResp is what the MCP server returned: body + content-type (JSON or an SSE stream —
// Streamable HTTP lets the server answer a POST with either).
type upstreamResp struct {
	body []byte
	ct   string
	sid  string // Mcp-Session-Id assigned by the server (initialize)
}

const maxUpstreamBody = 16 << 20

// upstreamCtx is what relaying a request needs from the client's request: the session the upstream issued
// (2025 revisions) and the client's headers, for the protocol version and trace context.
type upstreamCtx struct {
	session string
	hdr     http.Header
}

func upstreamOf(r *http.Request) upstreamCtx {
	return upstreamCtx{session: r.Header.Get("Mcp-Session-Id"), hdr: r.Header}
}

// relayedHeaders pass from the client to the upstream unchanged: the protocol revision (MCP 2026-07-28 requires it
// on every request) and W3C trace context. Credentials never pass: the upstream sees the gateway, not the caller.
var relayedHeaders = []string{"MCP-Protocol-Version", "traceparent", "tracestate", "baggage"}

// forward relays body upstream. Mcp-Method, Mcp-Name and Mcp-Param-* are written from the body itself (what the
// gateway checked) and the tool's listed schema; the client's own MCP headers never pass (mcpheaders.go).
func (p *MCPProxy) forward(body []byte, up upstreamCtx, accept string) (upstreamResp, error) {
	req, err := http.NewRequest(http.MethodPost, p.upstream, bytes.NewReader(body))
	if err != nil {
		return upstreamResp{}, err
	}
	req.Header.Set("content-type", "application/json")
	if accept == "" {
		accept = "application/json, text/event-stream"
	}
	req.Header.Set("accept", accept)
	if up.session != "" {
		req.Header.Set("Mcp-Session-Id", up.session)
	}
	for _, h := range relayedHeaders {
		if v := up.hdr.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	var m rpcMsg
	_ = json.Unmarshal(body, &m)
	if m.Method != "" {
		req.Header.Set("Mcp-Method", m.Method)
		if name := rpcTarget(m); name != "" {
			req.Header.Set("Mcp-Name", encodeMCPHeader(name))
		}
	}
	if m.Method == "tools/call" { // written from the checked body and the listed schema, never copied from the client
		if decl, ok := p.params.lookup(rpcTarget(m)); ok && len(decl) > 0 {
			for h, v := range mirroredParams(decl, callArgs(m)) {
				req.Header.Set(mcpParamPrefix+h, v)
			}
		}
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return upstreamResp{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody))
	ct := resp.Header.Get("content-type")
	if ct == "" {
		ct = "application/json"
	}
	return upstreamResp{body: b, ct: ct, sid: resp.Header.Get("Mcp-Session-Id")}, err
}

// forwardCall relays an adjudicated tools/call upstream, taints the session with its output and
// audits the ALLOW decision once, carrying the inspection of what came back (or none if the upstream
// failed). Auditing after the relay keeps one event per call: events are immutable once written.
func (p *MCPProxy) forwardCall(w http.ResponseWriter, body []byte, sess string, up upstreamCtx, accept, tool string, dec Decision) {
	resp, err := p.forward(body, up, accept)
	if err != nil {
		audit(dec)
		writeJSON(w, 502, map[string]string{"error": "upstream unavailable"})
		return
	}
	if ins, ok := p.taintOutput(resp, sess, mcpOriginTag(tool), dec.localOutput); ok { // tool output is untrusted → taints downstream calls
		dec.ResultFlags, dec.ResultBytes = ins.Flags, &ins.Bytes
	}
	if dec.Verdict == "ALLOW" && dec.contFp != "" {
		if asked, state := inputRequired(resp); asked { // its retry continues this round (continuation.go)
			p.conts.arm(sess, dec.contFp, contItem{Round: dec.contRound + 1, State: stateHash(state),
				AllowanceID: dec.AllowanceID})
		}
	}
	p.plans.recordChoices(dec.planRef, "mcp:"+tool, resultValues(resp))
	audit(dec)
	w.Header().Set("content-type", resp.ct)
	_, _ = w.Write(resp.body)
}

func isSSE(ct string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/event-stream")
}

// mapRPC applies fn to every JSON-RPC message in an upstream response — the body itself for JSON,
// or each event's joined `data:` payload for SSE (other fields are preserved). fn returns the
// replacement payload and whether it was verifiable; any unverifiable message makes ok=false.
func mapRPC(r upstreamResp, fn func([]byte) ([]byte, bool)) (out []byte, ok bool) {
	if !isSSE(r.ct) {
		return fn(r.body)
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(r.body), "\r\n", "\n"), "\r", "\n")
	events := strings.Split(text, "\n\n")
	ok = true
	var b strings.Builder
	for _, ev := range events {
		if strings.TrimSpace(ev) == "" {
			continue
		}
		var other []string
		var data []string
		for _, line := range strings.Split(ev, "\n") {
			if strings.HasPrefix(line, "data:") {
				data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			} else if line != "" {
				other = append(other, line)
			}
		}
		for _, l := range other {
			b.WriteString(l + "\n")
		}
		if len(data) > 0 {
			payload, good := fn([]byte(strings.Join(data, "\n")))
			if !good {
				ok = false
			}
			for _, l := range strings.Split(string(payload), "\n") {
				b.WriteString("data: " + l + "\n")
			}
		}
		b.WriteString("\n")
	}
	return []byte(b.String()), ok
}

// filterToolsList pins + filters a tools/list response in either transport. ok=false: unverifiable.
func (p *MCPProxy) filterToolsList(r upstreamResp) ([]byte, []quarantined, bool) {
	var fresh []quarantined
	out, ok := mapRPC(r, func(msg []byte) ([]byte, bool) {
		o, q, good := p.tools.FilterToolsList(msg)
		fresh = append(fresh, q...)
		return o, good
	})
	return out, fresh, ok
}

func (p *MCPProxy) auditQuarantines(fresh []quarantined, sess, mode string) {
	for _, q := range fresh {
		d := p.mcpDecision(Decision{Verdict: "BLOCK", Layer: layerToolInteg,
			Reason: "quarantined at tools/list: " + q.reason, ReasonCode: q.code,
			Action: "mcp:" + q.name}, sess)
		if mode == "monitor" {
			d.Mode = "monitor"
		}
		audit(d)
	}
}

const refreshID = `"xtrom-integrity-refresh"`

// refreshTools re-lists the upstream's tools (following nextCursor, ≤10 pages) so a tool the client
// learnt before this gateway started — or on a page we never saw — can be verified before the call.
func (p *MCPProxy) refreshTools(sess string, up upstreamCtx) {
	cursor := ""
	for page := 0; page < 10; page++ {
		params := "{}"
		if cursor != "" {
			cb, _ := json.Marshal(map[string]string{"cursor": cursor})
			params = string(cb)
		}
		body := []byte(`{"jsonrpc":"2.0","id":` + refreshID + `,"method":"tools/list","params":` + params + `}`)
		r, err := p.forward(body, up, "")
		if err != nil {
			return
		}
		p.learnParams(r)
		_, fresh, _ := p.filterToolsList(r)
		p.auditQuarantines(fresh, sess, p.toolMode())
		cursor = ""
		mapRPC(r, func(msg []byte) ([]byte, bool) {
			var m struct {
				Result struct {
					NextCursor string `json:"nextCursor"`
				} `json:"result"`
			}
			if json.Unmarshal(msg, &m) == nil && m.Result.NextCursor != "" {
				cursor = m.Result.NextCursor
			}
			return msg, true
		})
		if cursor == "" {
			return
		}
	}
}

// learnParams records the x-mcp-header declarations in a tools/list response (either transport).
func (p *MCPProxy) learnParams(r upstreamResp) {
	mapRPC(r, func(msg []byte) ([]byte, bool) {
		p.params.observe(msg)
		return msg, true
	})
}

// paramDecls is the called tool's x-mcp-header declarations for checking a tools/call's Mcp-Param headers. A tool
// this replica hasn't seen listed gets one throttled re-list first (shared with verifyTool), so a client whose
// list went through another replica, or before a restart, still has its headers checked and relayed.
func (p *MCPProxy) paramDecls(msg rpcMsg, sess string, up upstreamCtx, h http.Header) (map[string]string, bool) {
	if msg.Method != "tools/call" {
		return nil, false
	}
	tool := rpcTarget(msg)
	decl, known := p.params.lookup(tool)
	if known || p.tools == nil {
		return decl, known
	}
	hasParam := false
	for k := range h {
		if _, ok := mcpParamSuffix(k); ok {
			hasParam = true
			break
		}
	}
	if hasParam && p.tools.refreshDue(time.Now()) {
		p.refreshTools(sess, up)
		decl, known = p.params.lookup(tool)
	}
	return decl, known
}

// verifyTool is the tool-integrity gate for tools/call. An unseen name triggers one throttled
// refresh; if it is still not advertised it is UNVERIFIED (blocked in enforce mode).
func (p *MCPProxy) verifyTool(name, sess string, up upstreamCtx) (verdict, code, reason string) {
	if p.tools == nil || p.tools.mode == "off" {
		return "", "", ""
	}
	if !p.tools.Known(name) && p.tools.refreshDue(time.Now()) {
		p.refreshTools(sess, up)
	}
	code, reason = p.tools.Check(name, mcpSensitive(name))
	if code == rcToolProvisional {
		return "STEP_UP", code, reason
	}
	if code != "" {
		return "BLOCK", code, reason
	}
	return "", "", ""
}

func (p *MCPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxUpstreamBody))
	var msg rpcMsg
	if json.Unmarshal(body, &msg) != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid json-rpc"})
		return
	}
	// Sessions belong to the authenticated agent: agent B presenting agent A's
	// session ID gets a session of its own, never A's taint or A's session-scoped approvals. A caller that names no
	// conversation (MCP 2026-07-28 has no session header) joins its agent's keyless session (conversation.go). The
	// upstream still sees the session ID it issued, if any.
	agent, authMethod := inboundIdentity(r), inboundMethod(r)
	sess := sessionKey(agent, conversationKey(r.Header.Get))
	up := upstreamOf(r)
	accept := r.Header.Get("accept")

	decl, known := p.paramDecls(msg, sess, up, r.Header)
	if why := mcpHeaderMismatch(r.Header, msg, decl, known); why != "" {
		p.refuseHeaderMismatch(w, msg, sess, why)
		return
	}

	if msg.Method == "tools/call" {
		dec, name, ok := p.decideCall(msg, sess, up, agent, authMethod, "", r.Header.Get(planHeader))
		if !ok {
			p.writeBlocked(w, msg.ID, dec)
			return
		}
		p.forwardCall(w, body, sess, up, accept, name, dec)
		return
	}

	if d, stopped := p.stoppedRequest(msg, sess, ""); stopped {
		p.writeRPCError(w, msg.ID, d.Layer, d.Reason)
		return
	}
	// passthrough for initialize / prompts / etc.; tools/list is pinned + filtered on the way back.
	resp, err := p.forward(body, up, accept)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "upstream unavailable"})
		return
	}
	out := resp.body
	if msg.Method == "tools/list" {
		p.learnParams(resp)
	}
	if mode := p.toolMode(); msg.Method == "tools/list" && mode != "off" {
		filtered, fresh, ok := p.filterToolsList(resp)
		p.auditQuarantines(fresh, sess, mode)
		if !ok {
			// A tools/list we cannot parse could still hand the client unpinned tools: fail closed.
			d := p.mcpDecision(Decision{Verdict: "BLOCK", Layer: layerToolInteg, ReasonCode: rcToolUnverified,
				Reason: "tools/list response could not be verified (unparseable " + resp.ct + ")",
				Action: "mcp:tools/list"}, sess)
			if mode == "monitor" {
				d.Mode = "monitor"
				audit(d)
			} else {
				audit(d)
				p.writeRPCError(w, msg.ID, layerToolInteg, d.Reason)
				return
			}
		} else if !p.killed() {
			out = filtered // kill-switch: pins are still recorded, but the client sees the upstream list
		}
	}
	w.Header().Set("content-type", resp.ct)
	if isSSE(resp.ct) {
		w.Header().Set("cache-control", "no-cache")
	}
	if resp.sid != "" {
		w.Header().Set("Mcp-Session-Id", resp.sid)
	}
	_, _ = w.Write(out)
}

// stoppedPasses are the MCP methods that only open, keep or describe a session. While every agent is stopped, any other
// method (reading a resource, getting a prompt, a method this gateway doesn't know) is refused like a tool call.
var stoppedPasses = map[string]bool{"initialize": true, "ping": true, "server/discover": true, "tools/list": true,
	"resources/list": true, "resources/templates/list": true, "prompts/list": true}

// stoppedRequest refuses, and audits, a request that isn't a tool call while every agent is stopped.
// Tool calls are refused by decideCall.
func (p *MCPProxy) stoppedRequest(msg rpcMsg, sess, via string) (Decision, bool) {
	if p.held == nil || p.held("") != heldStopped || stoppedPasses[msg.Method] ||
		strings.HasPrefix(msg.Method, "notifications/") {
		return Decision{}, false
	}
	d := p.mcpDecisionVia(via, Decision{Verdict: "BLOCK", Layer: layerStopped, Reason: reasonWorkspaceStopped,
		ReasonCode: rcWorkspaceStopped, Action: "mcp:" + msg.Method}, sess)
	audit(d)
	return d, true
}

// decideCall is the decision for one tools/call, shared by the MCP proxy and the AgentCore hook: kill switch,
// tool integrity, live policy (fail closed when stale), MCP capabilities, taint/IFC against the session,
// allowances and monitor mode. ok=false: blocked or held (already audited); ok=true: the call may run (the
// caller audits it with its result). sess is the session key (agent-scoped when the caller authenticated); via
// names the AgentCore gateway the call came through ("" through the MCP proxy).
func (p *MCPProxy) decideCall(msg rpcMsg, sess string, up upstreamCtx, agent, authMethod, via, planID string) (dec Decision, name string, ok bool) {
	start := time.Now()
	var tp toolCallParams
	_ = json.Unmarshal(msg.Params, &tp)
	name = tp.Name
	if p.killed() {
		d := p.mcpDecisionVia(via, Decision{Verdict: "ALLOW", Layer: "L0:enforcement-disabled",
			Reason: "kill-switch active: enforcement_enabled=false", ReasonCode: "enforcement.disabled",
			Action: "mcp:" + tp.Name, TaintSource: true}, sess) // forwarded → its result is recorded untrusted
		d.ContextFlags = p.tracker(sess).contextFlags()
		heartbeat.observe(time.Since(start))
		killSwitchAllow.Inc()
		return d, name, true
	}
	// A quarantined agent can't call anything; a held one waits for a person.
	whose := agent
	if whose == "" {
		whose = p.agent
	}
	heldAs := ""
	if p.held != nil {
		heldAs = p.held(whose)
	}
	if layer, reason, code := heldRefusal(heldAs); code != "" {
		d := p.mcpDecisionVia(via, Decision{Verdict: "BLOCK", Layer: layer, Reason: reason,
			ReasonCode: code, Action: "mcp:" + tp.Name}, sess)
		heartbeat.observe(time.Since(start))
		audit(d)
		return d, name, false
	}
	// Tool integrity first: a rug-pulled / poisoned / unverified tool is never callable.
	if verdict, code, reason := p.verifyTool(tp.Name, sess, up); code != "" {
		q := p.mcpDecisionVia(via, Decision{Verdict: verdict, Layer: layerToolInteg, Reason: reason,
			ReasonCode: code, Action: "mcp:" + tp.Name}, sess)
		if p.toolMode() == "monitor" {
			q.Mode = "monitor"
			audit(q) // would-have-blocked; the call continues through the normal checks
		} else {
			heartbeat.observe(time.Since(start))
			audit(q)
			return q, name, false
		}
	}
	// Whose policy and approvals decide: the gateway agent's, or an authenticated agent's own.
	// An agent without a verified policy yet fails closed.
	policyGet, policyOffline, allowances := p.policyGet, p.policyOffline, p.allowances
	tuneGet, sensGet := p.tuneGet, p.sensGet
	if agent != "" && agent != p.agent {
		allowances = nil // never another agent's approvals
		if p.agents != nil {
			sc, ok := p.agents.scope(agent)
			if !ok {
				d := p.mcpDecisionVia(via, Decision{Verdict: "BLOCK", Layer: "L0:fail-closed",
					Reason: "no verified policy for this agent yet", ReasonCode: rcFailClosed, Action: "mcp:" + tp.Name}, sess)
				heartbeat.observe(time.Since(start))
				if failClosedTotal != nil {
					failClosedTotal.Inc()
				}
				audit(d)
				return d, name, false
			}
			policyGet, policyOffline, allowances = sc.policyGet, sc.policyOffline, sc.allowances
			tuneGet, sensGet = sc.tuneGet, sc.sensGet
		}
	}
	caps, allow, policyVersion := p.caps, p.allow, ""
	var pol mcpPolicy
	if policyGet != nil {
		c, a, e, v, ok := policyGet()
		if !ok { // never loosens, monitor or not
			d := p.mcpDecisionVia(via, Decision{Verdict: "BLOCK", Layer: "L0:fail-closed",
				Reason:     "policy cache stale past max_stale — control plane unreachable",
				ReasonCode: rcFailClosed, Action: "mcp:" + tp.Name, PolicyVersion: v}, sess)
			heartbeat.observe(time.Since(start))
			if failClosedTotal != nil {
				failClosedTotal.Inc()
			}
			audit(d)
			return d, name, false
		}
		caps, allow, policyVersion, pol.env = c, a, v, e
	}
	if tuneGet != nil {
		pol.tun = tuneGet()
	}
	if sensGet != nil {
		pol.sens = sensGet()
	}
	if !mcpToolAllowed(caps, tp.Name) {
		d := p.mcpDecisionVia(via, Decision{Verdict: "BLOCK", Layer: "L4:scope", Reason: "tool not in the policy's MCP capabilities",
			ReasonCode: rcScopeDeny, Action: "mcp:" + tp.Name, PolicyVersion: policyVersion}, sess)
		heartbeat.observe(time.Since(start))
		if p.monitoring() {
			d.Mode = "monitor"
			audit(d) // a would-block: the call continues through the normal checks
		} else {
			audit(d)
			return d, name, false
		}
	}
	tr := p.tracker(sess)
	margs := buildCallArgs(tp.Name, tp.Arguments, tr)
	// Advisory ML risk (xtrom-detection), as on /v1/authorize: only untrusted text is scored, a slow or failed
	// detector scores 0, and the score can only add a hold (>= 0.40) or block (>= 0.75), never allow anything.
	risk := scoreArgs(p.detector, margs)
	// A plan the agent's planner registered (plans.go). Tools are named "mcp:<tool>" in plans, as in the policy.
	var plan *planRef
	planNote, step := "", -1
	if planID != "" && p.plans != nil {
		plan, planNote = p.plans.resolve(planID, whose, sess)
		step = p.plans.stepFor(plan, "mcp:"+tp.Name, margs,
			planEnv{readOnly: pol.readOnly, known: pol.tun.known, directory: pol.tun.directory})
	}
	decideNow := func() Decision {
		d := decideMCPTuned(tp.Name, margs, allow, risk, tr.contextSteered(), pol)
		d = applyIntel(d, p.intel, callHosts(margs), allow) // known-bad destinations, inline
		if heldAs == "hold" && d.Verdict == "ALLOW" {
			d.Verdict, d.Layer, d.Reason, d.ReasonCode = "STEP_UP", layerQuarantine, reasonAgentHeld, rcAgentHeld
		}
		return d
	}
	pol.planned, pol.readOutside = step >= 0, tr.readOutside()
	if plan != nil {
		pol.hasPlan, pol.planActions, pol.readUntrusted = true, plan.rec.actions(), tr.readUntrusted()
	}
	dec = decideNow()
	if pol.planned && dec.Verdict == "ALLOW" {
		// A step runs once: only the call that takes it is planned; a racing repeat gets the ordinary rules.
		if took, err := p.plans.store.claim(plan.id, step, plan.expires); err == nil && took {
			dec.Planned, dec.Planner = true, plan.rec.Planner
		} else {
			pol.planned = false
			dec = decideNow()
		}
	}
	dec.PlanID, dec.PlanNote, dec.planRef = planID, planNote, plan // planRef: its source tools' lists are recorded
	dec.PolicyVersion = policyVersion
	if policyOffline != nil {
		dec.PolicyOffline = policyOffline()
	}
	dec.Action = "mcp:" + tp.Name
	dec.Tainted = argsTainted(margs)
	dec.TaintSources = tr.taintTags(tp.Arguments)
	dec.TaintSource = dec.Verdict == "ALLOW" // only a relayed call's result enters the session
	dec.ContextFlags = tr.contextFlags()
	dec.ContextTainted = tr.contextSteered() || dec.ReasonCode == rcContextTaintStep
	dec.localOutput = localCall(tp.Name, tp.Arguments) == "local"
	dec.SessionID = sessionTag(sess)
	dec.contFp = callFP("mcp:"+tp.Name, margs)
	if dec.Verdict == "STEP_UP" {
		dec.CallFp = dec.contFp
		// The retry of a round the server asked to finish with input continues it (continuation.go); otherwise
		// allowances belong to the deciding agent, with the session as the narrower "session" scope.
		dec = p.conts.continueHeld(dec, sess, dec.contFp, msg.Params)
		if dec.Verdict == "STEP_UP" {
			dec = applyAllowance(dec, allowances, hold{Action: dec.Action, ReasonCode: dec.ReasonCode,
				DestFp: dec.ToFp, SessionID: dec.SessionID, CallFp: dec.CallFp,
				Tainted: dec.Tainted, ContextTainted: dec.ContextTainted, CallOnly: dec.CallOnly})
		}
		dec.TaintSource = dec.Verdict == "ALLOW"
	}
	dec = p.mcpDecisionVia(via, dec, sess)
	if dec.Verdict == "STEP_UP" { // its exact values, for the approver's page (held.go): kept here, never sent anywhere
		dec = stampDecision(dec)
		heldCalls.remember(dec, margs)
	}
	dec.Auth = authMethod
	heartbeat.observe(time.Since(start))
	if p.monitoring() && !enforcedInMonitor(dec.ReasonCode) {
		dec.Mode = "monitor"
		dec.TaintSource = true // forwarded whatever the verdict: its result enters the session
	} else if dec.Verdict != "ALLOW" {
		audit(dec)
		return dec, name, false
	}
	return dec, name, true
}

// taintResult records every text the tool returned (content text, embedded resource text and
// structuredContent values) as untrusted under origin, and inspects the result(s). ok=false when the
// response carried no tool result (error / unparseable), so the decision gets no result fields.
func (p *MCPProxy) taintResult(resp upstreamResp, sess, origin string) (ResultInspection, bool) {
	return p.taintOutput(resp, sess, origin, false)
}

// taintOutput is taintResult; local: the call was a command that only did local work (knownlocal.go).
func (p *MCPProxy) taintOutput(resp upstreamResp, sess, origin string, local bool) (ResultInspection, bool) {
	var tr *Tracker // created lazily: only a real relayed result allocates session state
	var entry logEntry
	record := func(s string) {
		if strings.TrimSpace(s) == "" {
			return
		}
		if p.shared != nil { // one log entry per result, appended below
			entry.Texts = append(entry.Texts, s)
			return
		}
		if tr == nil {
			tr = p.sessions.get(sess)
		}
		tr.recordOutput(s, origin, false, local)
	}
	var results []any
	mapRPC(resp, func(msg []byte) ([]byte, bool) {
		var rm rpcMsg
		if json.Unmarshal(msg, &rm) != nil || len(rm.Result) == 0 {
			return msg, true
		}
		var res toolResult
		if json.Unmarshal(rm.Result, &res) == nil {
			for _, c := range res.Content {
				record(c.Text)
				if c.Resource != nil {
					record(c.Resource.Text)
				}
			}
		}
		var whole map[string]any
		if json.Unmarshal(rm.Result, &whole) == nil {
			results = append(results, whole)
			if sc, ok := whole["structuredContent"]; ok {
				var vals []string
				resultStrings(sc, &vals, 0)
				for _, v := range vals {
					record(v)
				}
				// The whole document too: value lineage reads whole fields from JSON (lineage_track.go), so a field
				// copied from a structured result is "typed", as in the SDKs, not free text.
				if doc, err := json.Marshal(sc); err == nil {
					record(string(doc))
				}
			}
		}
		return msg, true
	})
	if len(results) == 0 {
		if p.shared != nil {
			p.shared.record(sess, logEntry{Origin: origin, Texts: entry.Texts, Local: local})
		}
		return ResultInspection{}, false
	}
	var ins ResultInspection
	if len(results) == 1 {
		ins = inspectResult(results[0])
	} else {
		ins = inspectResult(results)
	}
	if p.shared != nil {
		p.shared.record(sess, logEntry{Origin: origin, Texts: entry.Texts, Flags: ins.Flags, Local: local})
		return ins, true
	}
	if len(ins.Flags) > 0 {
		if tr == nil {
			tr = p.sessions.get(sess)
		}
		tr.addResultFlags(ins.Flags)
	}
	return ins, true
}

// mcpDecisionVia is mcpDecision for a call that came through an AgentCore gateway (via = "<region>/<gateway-id>").
func (p *MCPProxy) mcpDecisionVia(via string, d Decision, sess string) Decision {
	d = p.mcpDecision(d, sess)
	d.AgentcoreGateway = via
	return d
}

func (p *MCPProxy) writeRPCError(w http.ResponseWriter, id json.RawMessage, layer, reason string) {
	w.Header().Set("content-type", "application/json")
	_, _ = w.Write(rpcErrorBody(id, layer, reason))
}

func rpcErrorBody(id json.RawMessage, layer, reason string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	eb, _ := json.Marshal(map[string]any{"code": -32001, "message": "Blocked by Xtrom [" + layer + "]: " + reason})
	out, _ := json.Marshal(map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "error": eb})
	return out
}

// refuseHeaderMismatch answers a request whose MCP headers disagree with its body (mcpheaders.go): HTTP 400 with the
// spec's HeaderMismatch error, never forwarded. A tool call is audited, since it is a way to run a call other than
// the one the gateway would check.
func (p *MCPProxy) refuseHeaderMismatch(w http.ResponseWriter, msg rpcMsg, sess, why string) {
	if msg.Method == "tools/call" {
		var tp toolCallParams
		_ = json.Unmarshal(msg.Params, &tp)
		audit(p.mcpDecision(Decision{Verdict: "BLOCK", Layer: "L0:protocol", ReasonCode: rcHeaderMismatch,
			Reason: why, Action: "mcp:" + tp.Name}, sess))
	}
	id := msg.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": rpcHeaderMismatch, "message": "Header mismatch: " + why}})
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write(out)
}

func (p *MCPProxy) writeBlocked(w http.ResponseWriter, id json.RawMessage, d Decision) {
	w.Header().Set("content-type", "application/json")
	_, _ = w.Write(blockedBody(id, d))
}

// blockedBody is the JSON-RPC answer a blocked or held tool call gets: a tool error naming the layer and reason.
func blockedBody(id json.RawMessage, d Decision) []byte {
	res := toolResult{IsError: true}
	res.Content = append(res.Content, toolContent{Type: "text", Text: withNextStep("⛔ Blocked by Xtrom ["+d.Layer+"]: "+d.Reason, d)})
	rb, _ := json.Marshal(res)
	out, _ := json.Marshal(rpcMsg{JSONRPC: "2.0", ID: id, Result: rb})
	return out
}
