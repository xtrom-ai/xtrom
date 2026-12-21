package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The held-call page (held.go, docs/design/APPROVAL-INTEGRITY.md): an approver sees a held call's exact values on
// the gateway, with a link the control plane signed for one approver, one call and at most 15 minutes.

type heldFixture struct {
	key   *ecdsa.PrivateKey
	store *heldStore
	now   time.Time
	h     http.Handler
}

func newHeldFixture(t *testing.T) *heldFixture {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &heldFixture{key: k, now: time.Unix(1_800_000_000, 0)}
	f.store = &heldStore{m: map[string]heldCall{}, now: func() time.Time { return f.now }}
	v := &ecdsaVerifier{pub: &k.PublicKey}
	f.h = newHeldHandler(f.store, func() policyVerifier { return v }, "acme")
	return f
}

func (f *heldFixture) link(t *testing.T, l heldLink) string {
	t.Helper()
	payload, _ := json.Marshal(l)
	d := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(signedBundle{Payload: base64.StdEncoding.EncodeToString(payload), Alg: "ES256",
		Sig: base64.StdEncoding.EncodeToString(sig)})
	return base64.RawURLEncoding.EncodeToString(env)
}

func (f *heldFixture) goodLink(t *testing.T, id string) heldLink {
	return heldLink{Kind: heldLinkKind, Tenant: "acme", Agent: "svc-pay", DecisionID: id, Approver: "alice@corp.example",
		Iat: f.now.Unix(), Exp: f.now.Add(10 * time.Minute).Unix()}
}

func (f *heldFixture) get(t *testing.T, id, link string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/held/"+id+"?t="+link, nil))
	return rec
}

func heldDecision(id string) Decision {
	return Decision{ID: id, Verdict: "STEP_UP", Identity: "svc-pay", Action: "wire_transfer",
		ReasonCode: "ifc.untrusted_content_stepup", Reason: "untrusted data reached content arg(s)", CallFp: "0a1b2c3d4e5f60718293a4b5c6d7e8f9"}
}

func TestHeldPage_ShowsTheExactValuesSafely(t *testing.T) {
	f := newHeldFixture(t)
	f.store.remember(heldDecision("dec_1"), map[string]Arg{
		"iban":   {Trust: "UNTRUSTED", Value: "GB29NWBK60161331926819", Lineage: "typed"},
		"amount": {Trust: "UNTRUSTED", Value: "98.70", Lineage: "delegated"},
		"memo":   {Trust: "UNTRUSTED", Value: "<script>alert(1)</script> pay\u202eemit\u200bx\nnext", Lineage: "free"},
		"note":   {Trust: "TRUSTED", Value: "December bill"},
	})
	rec := f.get(t, "dec_1", f.link(t, f.goodLink(t, "dec_1")))
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, body)
	}
	for _, want := range []string{"GB29NWBK60161331926819", "98.70", "December bill", "0A1B-2C3D",
		"chosen from a list a tool returned", "from a source the user pointed at", "copied from untrusted text",
		"written by the agent", "U&#43;202E", "U&#43;200B", "↵", "&lt;script&gt;", "Untrusted content reached this action"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, never := range []string{"<script>", "\u202e", "\u200b", "<form", "onclick"} {
		if strings.Contains(body, never) {
			t.Errorf("page must not contain %q", never)
		}
	}
	h := rec.Header()
	if !strings.Contains(h.Get("content-security-policy"), "default-src 'none'") || h.Get("cache-control") != "no-store" ||
		h.Get("referrer-policy") != "no-referrer" || h.Get("x-frame-options") != "DENY" || h.Get("x-content-type-options") != "nosniff" {
		t.Fatalf("headers: %v", h)
	}
	if strings.Contains(h.Get("content-security-policy"), "unsafe-inline") || strings.Contains(h.Get("content-security-policy"), "script-src") {
		t.Fatalf("no scripts, no inline styles beyond the hashed sheet: %s", h.Get("content-security-policy"))
	}
}

func TestHeldPage_RefusesEveryBadLink(t *testing.T) {
	f := newHeldFixture(t)
	f.store.remember(heldDecision("dec_1"), map[string]Arg{"iban": {Trust: "UNTRUSTED", Value: "GB29", Lineage: "typed"}})
	good := f.goodLink(t, "dec_1")
	mut := func(m func(*heldLink)) string { l := good; m(&l); return f.link(t, l) }
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged := (&heldFixture{key: other}).link(t, good)
	cases := map[string]string{
		"expired":           mut(func(l *heldLink) { l.Exp = f.now.Unix() - 1 }),
		"lives too long":    mut(func(l *heldLink) { l.Exp = l.Iat + 3600 }),
		"from the future":   mut(func(l *heldLink) { l.Iat = f.now.Unix() + 3600; l.Exp = l.Iat + 60 }),
		"another call":      mut(func(l *heldLink) { l.DecisionID = "dec_2" }),
		"another tenant":    mut(func(l *heldLink) { l.Tenant = "other" }),
		"another kind":      mut(func(l *heldLink) { l.Kind = "policy" }),
		"no approver":       mut(func(l *heldLink) { l.Approver = "" }),
		"forged":            forged,
		"not a link":        "bm90IGEgbGluaw",
		"empty":             "",
		"oversized garbage": strings.Repeat("A", 20_000),
	}
	for name, link := range cases {
		rec := f.get(t, "dec_1", link)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "GB29") {
			t.Errorf("%s: status %d, values shown: %v", name, rec.Code, strings.Contains(rec.Body.String(), "GB29"))
		}
	}
	// A valid link for another agent's call shows nothing.
	rec := f.get(t, "dec_1", mut(func(l *heldLink) { l.Agent = "svc-other" }))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "GB29") {
		t.Fatalf("other agent: %d", rec.Code)
	}
	// Only GET.
	post := httptest.NewRecorder()
	f.h.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/v1/held/dec_1?t="+f.link(t, good), nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", post.Code)
	}
	// No signing key: no page at all.
	nokey := newHeldHandler(f.store, func() policyVerifier { return nil }, "acme")
	r := httptest.NewRecorder()
	nokey.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/v1/held/dec_1?t="+f.link(t, good), nil))
	if r.Code != http.StatusNotFound || strings.Contains(r.Body.String(), "GB29") {
		t.Fatalf("no key: %d", r.Code)
	}
}

func TestHeldStore_BoundedAndExpiring(t *testing.T) {
	f := newHeldFixture(t)
	for i := 0; i < heldMax+5; i++ {
		f.store.remember(heldDecision("dec_"+itoa(i)), map[string]Arg{"x": {Trust: "TRUSTED", Value: "v"}})
	}
	if len(f.store.m) != heldMax || len(f.store.order) != heldMax {
		t.Fatalf("kept %d", len(f.store.m))
	}
	if _, ok := f.store.get("dec_0"); ok {
		t.Fatal("the oldest is evicted")
	}
	f.store.remember(heldDecision("dec_long"), map[string]Arg{"body": {Trust: "UNTRUSTED", Value: strings.Repeat("é", heldValueRunes+10)}})
	if h, _ := f.store.get("dec_long"); h.Args[0].Cut != 10 {
		t.Fatalf("a long value is cut and the cut counted: %+v", h.Args[0].Cut)
	}
	allow := heldDecision("dec_allow")
	allow.Verdict = "ALLOW"
	f.store.remember(allow, map[string]Arg{"x": {Value: "v"}})
	if _, ok := f.store.get("dec_allow"); ok {
		t.Fatal("only held calls are kept")
	}
	f.now = f.now.Add(heldTTL + time.Minute)
	if _, ok := f.store.get("dec_long"); ok {
		t.Fatal("kept 24 hours, not longer")
	}
}

func TestHeldReasonsAreTheEngines(t *testing.T) {
	b, err := os.ReadFile("../../../xtrom-engine/xtrom/reason_text.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref struct {
		Reasons map[string]string `json:"reasons"`
	}
	if err := json.Unmarshal(b, &ref); err != nil {
		t.Fatal(err)
	}
	for code, text := range heldReasons {
		if ref.Reasons[code] != text {
			t.Errorf("%s differs from reason_text.json", code)
		}
	}
	for code := range coverable {
		if heldReasons[code] == "" {
			t.Errorf("a call can be held for %s but the page has no words for it", code)
		}
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestHeldViewURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://gw.corp.example":        "https://gw.corp.example/v1/held/",
		"https://gw.corp.example/xtrom/": "https://gw.corp.example/xtrom/v1/held/",
		"http://localhost:8080":          "http://localhost:8080/v1/held/",
		"http://gw.corp.example":         "",
		"https://u:p@gw.corp.example":    "",
		"https://gw.corp.example/?a=1":   "",
		"https://gw.corp.example/#x":     "",
		"javascript:alert(1)":            "",
		"":                               "",
	} {
		if got := heldViewURL(in, true); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	if heldViewURL("https://gw.corp.example", false) != "" {
		t.Error("no policy key, no page, nothing to link to")
	}
}
