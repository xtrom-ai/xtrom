// The held-call page (docs/design/APPROVAL-INTEGRITY.md): an approver sees the exact values of a call Xtrom is holding,
// served by this gateway, so the values never leave the customer's environment (founder decision A, 2026-12-19).
//
//   - Every held call's arguments are kept here (memory, or the encrypted shared store with several replicas), bounded
//     and for 24 hours, keyed by its decision id. They are never logged and never sent to the control plane.
//   - GET /v1/held/<decision id>?t=<link> shows them. The link is minted by the control plane for one approver, one
//     decision and at most 15 minutes, signed like a policy bundle, and verified here with the same key. No key, no page.
//   - The page renders the call from what the engine decided on (not from anything the agent said about it), with each
//     value escaped, invisible and direction-changing characters made visible, and where each value came from. It shows
//     the call code (from the call fingerprint) that Xtrom shows on the approval: the approval covers exactly this call.
//   - No scripts, no forms: the decision is made in Xtrom, where roles and passkeys apply.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	heldMax        = 10_000         // held calls one gateway keeps in memory
	heldTTL        = 24 * time.Hour // how long a held call's values are kept
	heldValueRunes = 4096           // characters of one value kept
	heldShowRunes  = 2000           // characters of one value shown before "… more"
	heldArgsMax    = 64             // arguments kept per call
	heldLinkMaxAge = 15 * time.Minute
	heldLinkKind   = "held_view"
)

type heldArg struct {
	Name      string `json:"n"`
	Value     string `json:"v"`
	Untrusted bool   `json:"u,omitempty"`
	Lineage   string `json:"l,omitempty"`
	Cut       int    `json:"c,omitempty"` // characters not kept
}

type heldCall struct {
	ID         string    `json:"id"`
	Agent      string    `json:"agent"`
	Action     string    `json:"action"`
	ReasonCode string    `json:"rc"`
	Reason     string    `json:"reason"`
	CallFp     string    `json:"fp"`
	Args       []heldArg `json:"args"`
	At         int64     `json:"at"`
}

type heldStore struct {
	mu     sync.Mutex
	m      map[string]heldCall
	order  []string
	shared *sharedState
	now    func() time.Time
}

var heldCalls = &heldStore{m: map[string]heldCall{}, now: time.Now}

// remember keeps a held call's values for its approver (d must carry its id: stampDecision first).
func (s *heldStore) remember(d Decision, args map[string]Arg) {
	if s == nil || d.Verdict != "STEP_UP" || d.ID == "" {
		return
	}
	h := heldCall{ID: d.ID, Agent: d.Identity, Action: d.Action, ReasonCode: d.ReasonCode, Reason: d.Reason,
		CallFp: d.CallFp, At: s.now().Unix()}
	names := make([]string, 0, len(args))
	for k := range args {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if len(h.Args) >= heldArgsMax {
			break
		}
		a := args[k]
		v, cut := a.Value, 0
		if n := utf8.RuneCountInString(v); n > heldValueRunes {
			v, cut = string([]rune(v)[:heldValueRunes]), n-heldValueRunes
		}
		ha := heldArg{Name: k, Value: v, Untrusted: a.Trust != "TRUSTED", Cut: cut}
		if ha.Untrusted {
			ha.Lineage = lineageOf(a)
		}
		h.Args = append(h.Args, ha)
	}
	s.mu.Lock()
	if _, dup := s.m[h.ID]; !dup {
		s.order = append(s.order, h.ID)
	}
	s.m[h.ID] = h
	for len(s.order) > heldMax {
		delete(s.m, s.order[0])
		s.order = s.order[1:]
	}
	shared := s.shared
	s.mu.Unlock()
	if shared != nil && shared.up() {
		if b, err := json.Marshal(h); err == nil {
			key := shared.crypto.name("held", h.ID)
			ctx, cancel := shared.ctx()
			if err := shared.store.put(ctx, key, shared.crypto.seal(key, b), heldTTL); err != nil {
				shared.failed(err)
			}
			cancel()
		}
	}
}

// get returns a live held call: this replica's memory first, then the shared store.
func (s *heldStore) get(id string) (heldCall, bool) {
	s.mu.Lock()
	h, ok := s.m[id]
	shared := s.shared
	s.mu.Unlock()
	if !ok && shared != nil && shared.up() {
		key := shared.crypto.name("held", id)
		ctx, cancel := shared.ctx()
		b, err := shared.store.get(ctx, key)
		cancel()
		if err == nil && b != nil {
			if raw, err := shared.crypto.open(key, b); err == nil && json.Unmarshal(raw, &h) == nil && h.ID == id {
				ok = true
			}
		}
	}
	if !ok || s.now().Sub(time.Unix(h.At, 0)) > heldTTL {
		return heldCall{}, false
	}
	return h, true
}

// heldViewURL is where approvers open held calls, from XTROM_PUBLIC_URL (this gateway's address as approvers' browsers
// reach it), reported in the heartbeat so the console can link there. "" unless the page can run (a policy key) and the
// address is https (http only for localhost), with no credentials, query or fragment.
func heldViewURL(public string, haveKey bool) string {
	if public == "" || !haveKey {
		return ""
	}
	u, err := url.Parse(strings.TrimRight(public, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	host := u.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return ""
	}
	return u.String() + "/v1/held/"
}

// heldLink is what the control plane signs for one approver to view one held call.
type heldLink struct {
	Kind       string `json:"kind"`
	Tenant     string `json:"tenant"`
	Agent      string `json:"agent"`
	DecisionID string `json:"decision_id"`
	Approver   string `json:"approver"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
}

var errHeldLink = errors.New("this link isn't valid: it has expired or is not for this call")

// verifyHeldLink checks a link (base64url of a signed envelope, as a policy bundle is signed) for decision id.
func verifyHeldLink(v policyVerifier, raw, tenant, id string, now time.Time) (heldLink, error) {
	var l heldLink
	if v == nil {
		return l, errHeldLink
	}
	env, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil || len(env) > 8<<10 {
		return l, errHeldLink
	}
	var sb signedBundle
	if json.Unmarshal(env, &sb) != nil || sb.Payload == "" || sb.Sig == "" || sb.Alg != v.Alg() {
		return l, errHeldLink
	}
	if ev, ok := v.(*ecdsaVerifier); ok && ev.kid != "" && sb.Kid != ev.kid {
		return l, errHeldLink
	}
	payload, err := base64.StdEncoding.DecodeString(sb.Payload)
	if err != nil || v.Verify(payload, sb.Sig) != nil || json.Unmarshal(payload, &l) != nil {
		return heldLink{}, errHeldLink
	}
	t := now.Unix()
	switch {
	case l.Kind != heldLinkKind, l.Tenant == "", l.Tenant != tenant, l.DecisionID != id, l.Approver == "",
		l.Exp <= t, l.Iat > t+60, l.Exp-l.Iat > int64(heldLinkMaxAge/time.Second):
		return heldLink{}, errHeldLink
	}
	return l, nil
}

// visibleSeg is a run of text, or a marker for a character a person could not otherwise see.
type visibleSeg struct {
	Text string
	Mark string
}

// visible splits s so that controls, invisible format characters (zero-width, direction overrides) and line breaks
// show as markers: an injected value can't hide part of itself or reorder what the approver reads.
func visible(s string, limit int) ([]visibleSeg, int) {
	var out []visibleSeg
	var b strings.Builder
	n, more := 0, 0
	flush := func() {
		if b.Len() > 0 {
			out = append(out, visibleSeg{Text: b.String()})
			b.Reset()
		}
	}
	for _, r := range s {
		if n >= limit {
			more++
			continue
		}
		n++
		switch {
		case r == '\n':
			flush()
			out = append(out, visibleSeg{Mark: "↵"})
		case r == '\t':
			flush()
			out = append(out, visibleSeg{Mark: "⇥"})
		case unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError || unicode.Is(unicode.Co, r):
			flush()
			out = append(out, visibleSeg{Mark: fmt.Sprintf("U+%04X", r)})
		default:
			b.WriteRune(r)
		}
	}
	flush()
	return out, more
}

// lineageWords says in plain words where a value came from.
func lineageWords(a heldArg) string {
	if !a.Untrusted {
		return "written by the agent"
	}
	switch a.Lineage {
	case "user":
		return "from the user's request"
	case "known":
		return "a destination you already use"
	case "delegated":
		return "from a source the user pointed at"
	case "typed":
		return "chosen from a list a tool returned"
	}
	return "copied from untrusted text"
}

// heldReasons: the plain sentence for each reason a call can be held for — a copy of those entries of
// xtrom-engine/xtrom/reason_text.json that TestHeldReasonsAreTheEngines keeps equal.
var heldReasons = map[string]string{
	"agent.held":                       "Your security team is reviewing this agent — needs approval",
	"intel.risky_destination":          "Destination flagged by threat intelligence — needs approval",
	"tool.provisional_pin":             "This tool is new and not yet confirmed — needs approval",
	"ifc.untrusted_content_stepup":     "Untrusted content reached this action — needs approval",
	"ifc.context_tainted_stepup":       "Sensitive action after untrusted input in this session",
	"policy.destructive_prod_stepup":   "Destructive action in production — needs approval",
	"policy.transfer_threshold_stepup": "Transfer above the approval threshold",
	"egress.secret_to_durable_sink":    "A secret was headed into durable storage — needs approval",
	"egress.pii_stepup":                "Personal data headed to a destination not on the allowlist — needs approval",
	"risk.elevated_stepup":             "Elevated behavioural risk — needs approval",
}

func reasonText(code string) string { return heldReasons[code] }

// callCode is the short code Xtrom shows on the approval for the same call: the first 8 characters of its fingerprint.
func callCode(fp string) string {
	if len(fp) < 8 {
		return ""
	}
	c := strings.ToUpper(fp[:8])
	return c[:4] + "-" + c[4:]
}

var heldCSS = `body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#1b1b1f}
h1{font-size:20px;margin:0 0 4px}.sub{color:#5b5b66;margin:0 0 24px}.code{font:600 18px ui-monospace,monospace;
letter-spacing:.08em;background:#f2f2f5;padding:2px 8px;border-radius:6px}table{border-collapse:collapse;width:100%}
td,th{text-align:left;vertical-align:top;padding:10px 8px;border-top:1px solid #e4e4ea}th{width:30%;font-weight:600}
.v{font:14px ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}.m{background:#fde68a;color:#7c2d12;
padding:0 3px;border-radius:3px;font-size:12px}.src{color:#5b5b66;font-size:13px}.risk{color:#9f1239}.note{margin-top:24px;
color:#5b5b66;font-size:13px}`

var heldCSSHash = func() string {
	h := sha256.Sum256([]byte(heldCSS))
	return "sha256-" + base64.StdEncoding.EncodeToString(h[:])
}()

var heldPage = template.Must(template.New("held").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>{{.Title}} · Xtrom</title><style>` + heldCSS + `</style></head><body>
<h1>{{.Title}}</h1><p class="sub">{{.Sub}}</p>
{{if .Call}}
<p>Xtrom is holding <strong>{{.Call.Action}}</strong> for agent <strong>{{.Call.Agent}}</strong>: {{.Reason}}</p>
{{if .Code}}<p>Approve only if Xtrom shows the code <span class="code">{{.Code}}</span> for this call.</p>{{end}}
<table>{{range .Args}}<tr><th>{{.Name}}<div class="src{{if .Risky}} risk{{end}}">{{.Source}}</div></th>
<td class="v">{{range .Segs}}{{if .Mark}}<span class="m">{{.Mark}}</span>{{else}}{{.Text}}{{end}}{{end}}{{if .More}}<span class="m">… {{.More}} more characters</span>{{end}}</td></tr>{{end}}</table>
<p class="note">These are the exact values that run if you approve. Your gateway shows them; they never leave your
environment. Go back to Xtrom to approve or deny.</p>
{{end}}</body></html>`))

type heldViewArg struct {
	Name, Source string
	Risky        bool
	Segs         []visibleSeg
	More         int
}

func renderHeld(w http.ResponseWriter, status int, title, sub string, h *heldCall) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("referrer-policy", "no-referrer")
	w.Header().Set("x-content-type-options", "nosniff")
	w.Header().Set("x-frame-options", "DENY")
	w.Header().Set("content-security-policy",
		"default-src 'none'; style-src '"+heldCSSHash+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	data := map[string]any{"Title": title, "Sub": sub} // the stylesheet is a constant in the template source
	if h != nil {
		var args []heldViewArg
		for _, a := range h.Args {
			segs, more := visible(a.Value, heldShowRunes)
			args = append(args, heldViewArg{Name: a.Name, Source: lineageWords(a), Risky: a.Untrusted && a.Lineage != "user" && a.Lineage != "known",
				Segs: segs, More: more + a.Cut})
		}
		reason := reasonText(h.ReasonCode)
		if reason == "" {
			reason = h.Reason
		}
		data["Call"], data["Args"], data["Code"], data["Reason"] = h, args, callCode(h.CallFp), reason
	}
	w.WriteHeader(status)
	_ = heldPage.Execute(w, data)
}

// newHeldHandler serves GET /v1/held/<decision id>?t=<link>.
func newHeldHandler(store *heldStore, verifier func() policyVerifier, tenant string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/held/")
		v := verifier()
		if v == nil {
			renderHeld(w, http.StatusNotFound, "Not available", "This gateway has no policy signing key, so it can't verify "+
				"links from Xtrom and doesn't show held calls.", nil)
			return
		}
		link, err := verifyHeldLink(v, r.URL.Query().Get("t"), tenant, id, store.now())
		if err != nil {
			renderHeld(w, http.StatusForbidden, "Link not valid", "It has expired or is not for this call. Open the call "+
				"again from Xtrom to get a new link.", nil)
			return
		}
		h, ok := store.get(id)
		if !ok || h.Agent != link.Agent {
			renderHeld(w, http.StatusNotFound, "No longer here", "This gateway keeps a held call's values for 24 hours. "+
				"Ask the agent to try again; the new call will be held with its values.", nil)
			return
		}
		renderHeld(w, http.StatusOK, "Check before you approve", "The call Xtrom is holding, exactly as it would run.", &h)
	})
}
