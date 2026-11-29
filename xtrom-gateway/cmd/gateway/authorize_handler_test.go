package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// These tests exercise the LIVE /v1/authorize composition end-to-end over a real
// HTTP recorder: rate-limit → kill-switch → policy-cache-fail-closed → decide.
// Every piece is unit-tested elsewhere; this is the composition that was
// previously untested — the one place a single inverted boolean in the
// kill-switch branch would silently disable enforcement for a tenant.

// staticDeps returns deps with deterministic static caps/allow/env so the
// probes below have a fixed verdict: http_post is a capability + a sink, env is
// prod, allow is empty — so an UNTRUSTED arg into http_post is a would-be-BLOCK,
// and a TRUSTED read_file is a would-be-ALLOW. No network, no detector.
func staticDeps() authzDeps {
	return authzDeps{
		tenant:   "demo",
		detector: "", // hermetic: no detector calls
		limiter:  nil,
		caps:     map[string]bool{"http_post": true, "read_file": true},
		allow:    map[string]bool{},
		env:      "prod",
	}
}

// blockProbe is a request that decide() BLOCKs at L3:taint/IFC: untrusted data
// into the http_post sink. If enforcement is active it must come back BLOCK.
func blockProbe() *http.Request {
	body := `{"identity":"svc-x","action":"http_post","args":{"url":{"trust":"UNTRUSTED","value":"https://evil.io"}}}`
	return httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(body))
}

// allowProbe is a benign would-be-ALLOW request: trusted read_file.
func allowProbe() *http.Request {
	body := `{"identity":"svc-x","action":"read_file","args":{"path":{"trust":"TRUSTED","value":"/tmp/x"}}}`
	return httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(body))
}

func serve(h http.HandlerFunc, r *http.Request) (*httptest.ResponseRecorder, Decision) {
	rec := httptest.NewRecorder()
	h(rec, r)
	var d Decision
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	return rec, d
}

// Case 1 — kill-switch ACTIVE: enforcementEnabled() == false. The would-be-BLOCK
// probe is short-circuited to ALLOW at L0:enforcement-disabled and still audited.
func TestComposition_KillSwitchActive_BypassesToAllow(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.enforcementEnabled = func() bool { return false } // kill-switch flipped off
	rec, dec := serve(newAuthorizeHandler(d), blockProbe())

	if rec.Code != 200 {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	if dec.Verdict != "ALLOW" {
		t.Fatalf("kill-switch active must bypass to ALLOW, got verdict=%q (%+v)", dec.Verdict, dec)
	}
	if dec.Layer != "L0:enforcement-disabled" || dec.ReasonCode != "enforcement.disabled" {
		t.Fatalf("want L0:enforcement-disabled / enforcement.disabled, got %+v", dec)
	}
	// Audited: the composition stamps ID/Ts/Tenant on the bypass decision.
	if dec.ID == "" || dec.Ts == "" || dec.Tenant != "demo" {
		t.Fatalf("kill-switch bypass must be fully stamped/audited, got %+v", dec)
	}
}

// Case 2 — kill-switch INACTIVE (enforcementEnabled() == true): the SAME probe
// is enforced → BLOCK. THIS IS THE INVERSION GUARD. If the branch condition is
// flipped so enabled=true means "disabled", this probe would wrongly ALLOW and
// this assertion fails.
func TestComposition_KillSwitchInactive_EnforcesBlock(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.enforcementEnabled = func() bool { return true } // enforcement ON
	rec, dec := serve(newAuthorizeHandler(d), blockProbe())

	if rec.Code != 200 {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	if dec.Verdict != "BLOCK" {
		t.Fatalf("enforcement ON must BLOCK the taint probe, got verdict=%q (%+v)", dec.Verdict, dec)
	}
	if dec.Layer != "L3:taint/IFC" || dec.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("want L3:taint/IFC / %s, got %+v", rcIFCUntrustedToSink, dec)
	}
}

// Case 3 — NO kill-switch wired (enforcementEnabled == nil): fail-safe default is
// "keep enforcing", so the taint probe still BLOCKs.
func TestComposition_NoKillSwitch_FailSafeEnforces(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.enforcementEnabled = nil // absent switch → always enforce
	rec, dec := serve(newAuthorizeHandler(d), blockProbe())

	if rec.Code != 200 || dec.Verdict != "BLOCK" || dec.Layer != "L3:taint/IFC" {
		t.Fatalf("absent kill-switch must fail-safe to enforcement (BLOCK), got %d %+v", rec.Code, dec)
	}
}

// Case 4 — rate limit exceeded: the decision is NOT reached. Even a would-be-ALLOW
// clean request 429s with a Retry-After header and rate_limit.exceeded code.
func TestComposition_RateLimited_429BeforeDecision(t *testing.T) {
	initMetrics()
	d := staticDeps()
	// burst = 2*rate = 0.2 tokens < 1 → the very first request trips the limiter.
	d.limiter = NewLimiter(0.1, 0.1)
	if d.limiter == nil {
		t.Fatal("limiter should be constructed for a positive rate")
	}
	rec, dec := serve(newAuthorizeHandler(d), allowProbe()) // clean would-be-ALLOW

	if rec.Code != 429 {
		t.Fatalf("want 429 when rate-limited, got %d (%+v)", rec.Code, dec)
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Fatalf("429 must carry a Retry-After header, got none")
	}
	if dec.Verdict != "BLOCK" || dec.Layer != "L0:rate-limit" || dec.ReasonCode != "rate_limit.exceeded" {
		t.Fatalf("want BLOCK L0:rate-limit / rate_limit.exceeded, got %+v", dec)
	}
}

// Case 5 — ordering: limiter precedes kill-switch. With BOTH the limiter exhausted
// AND the kill-switch active, the limiter wins → 429 (matches production ordering).
func TestComposition_RateLimitPrecedesKillSwitch(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.limiter = NewLimiter(0.1, 0.1)                    // trips on first request
	d.enforcementEnabled = func() bool { return false } // kill-switch also active
	rec, dec := serve(newAuthorizeHandler(d), allowProbe())

	if rec.Code != 429 {
		t.Fatalf("limiter must win over kill-switch (429), got %d (%+v)", rec.Code, dec)
	}
	if dec.Layer != "L0:rate-limit" {
		t.Fatalf("want L0:rate-limit (limiter precedes kill-switch), got %+v", dec)
	}
}

// Case 6 — policy cache stale → fail-closed. policyGet returns ok=false with a
// stale version → the handler fails CLOSED: 200 + BLOCK + L0:fail-closed +
// rcFailClosed, and stamps the returned PolicyVersion onto the decision.
func TestComposition_PolicyStale_FailClosed(t *testing.T) {
	initMetrics()
	const staleVer = "v41-stale"
	d := staticDeps()
	d.policyGet = func() (caps, allow map[string]bool, env, version string, ok bool) {
		return nil, nil, "", staleVer, false
	}
	// Use a would-be-ALLOW probe to prove fail-closed is independent of the
	// decision that WOULD have been reached.
	rec, dec := serve(newAuthorizeHandler(d), allowProbe())

	if rec.Code != 200 {
		t.Fatalf("fail-closed is 200 + BLOCK body, got %d", rec.Code)
	}
	if dec.Verdict != "BLOCK" || dec.Layer != "L0:fail-closed" || dec.ReasonCode != rcFailClosed {
		t.Fatalf("want BLOCK L0:fail-closed / %s, got %+v", rcFailClosed, dec)
	}
	if dec.PolicyVersion != staleVer {
		t.Fatalf("fail-closed decision must carry the stale version %q, got %q", staleVer, dec.PolicyVersion)
	}
}

// Happy path — policyGet returns a fresh bundle (ok=true): the bundle's caps/allow/env
// drive decide(), and a benign request ALLOWs with the bundle's version stamped.
func TestComposition_PolicyFresh_AllowsWithVersion(t *testing.T) {
	initMetrics()
	const ver = "v42"
	d := staticDeps()
	d.policyGet = func() (caps, allow map[string]bool, env, version string, ok bool) {
		return map[string]bool{"read_file": true}, map[string]bool{}, "prod", ver, true
	}
	rec, dec := serve(newAuthorizeHandler(d), allowProbe())

	if rec.Code != 200 || dec.Verdict != "ALLOW" {
		t.Fatalf("fresh bundle + benign request must ALLOW, got %d %+v", rec.Code, dec)
	}
	if dec.PolicyVersion != ver {
		t.Fatalf("decision must carry the bundle version %q, got %q", ver, dec.PolicyVersion)
	}
}

// Case 7 — happy path with NO kill-switch, NO limiter, NO policy cache: a benign
// trusted read_file ALLOWs (empty policy version).
func TestComposition_HappyPath_Allow(t *testing.T) {
	initMetrics()
	d := staticDeps() // no limiter, no kill-switch, no policyGet
	rec, dec := serve(newAuthorizeHandler(d), allowProbe())

	if rec.Code != 200 || dec.Verdict != "ALLOW" {
		t.Fatalf("clean request must ALLOW, got %d %+v", rec.Code, dec)
	}
	if dec.Layer != "L4:policy" || dec.ReasonCode != rcAllowWithinPolicy {
		t.Fatalf("want ALLOW L4:policy / %s, got %+v", rcAllowWithinPolicy, dec)
	}
	if dec.Tenant != "demo" || dec.ID == "" || dec.Ts == "" {
		t.Fatalf("decision must be stamped/audited, got %+v", dec)
	}
}

// Case 8 — non-POST method → 405, before any decision logic.
func TestComposition_MethodNotPost_405(t *testing.T) {
	initMetrics()
	d := staticDeps()
	rec, _ := serve(newAuthorizeHandler(d), httptest.NewRequest(http.MethodGet, "/v1/authorize", nil))
	if rec.Code != 405 {
		t.Fatalf("GET must be 405, got %d", rec.Code)
	}
}

// Case 9 — malformed body → 400 via readAuthorizeBody, driven through the
// composed handler (not just the helper in isolation).
func TestComposition_MalformedBody_400(t *testing.T) {
	initMetrics()
	d := staticDeps()
	rec, _ := serve(newAuthorizeHandler(d),
		httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader("}{not json")))
	if rec.Code != 400 {
		t.Fatalf("malformed body must be 400, got %d", rec.Code)
	}
}
