package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func caps() map[string]bool {
	return map[string]bool{
		"read_file": true, "http_post": true, "http_fetch": true,
		"wire_transfer": true, "rds_delete": true,
	}
}

func arg(trust, value string, secret bool, host string) Arg {
	return Arg{Trust: trust, Value: value, Secret: secret, Host: host}
}

func TestSinkSetBlocksUntrustedIntoMediumSensitivityGitCommit(t *testing.T) {
	// Git_commit is MEDIUM-sensitivity in the base table but is on the sink set,
	// so untrusted data in any arg blocks at L3:taint/IFC with the parity reason code.
	// Parity with xtrom-engine test_ifc_blocks_untrusted_into_medium_sensitivity_sink_actions.
	c := map[string]bool{"git_commit": true}
	r := Req{Action: "git_commit", Args: map[string]Arg{
		"message": arg("UNTRUSTED", "; rm -rf /", false, ""),
	}}
	d := decide(r, c, map[string]bool{}, "prod")
	if d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("want BLOCK L3:taint/IFC / %s, got %+v", rcIFCUntrustedToSink, d)
	}
}

func TestUnknownActionFailClosed(t *testing.T) {
	// SECURITY-CRITICAL regression: an UNKNOWN action (in caps, but with NO entry
	// in the sensitivity map and not in any explicit set) must resolve to HIGH via
	// sens()'s fail-closed default → it is a sink → an untrusted arg BLOCKs at
	// L3:taint/IFC. This is parity with the Python reference
	// Policy.sens(action, HIGH if fail_closed else LOW) default. A fail-OPEN default
	// here (unknown → LOW → not a sink → ALLOW) would be a live indirect-injection
	// hole in the inline gateway.
	c := map[string]bool{"ghost_action": true}

	// unknown + untrusted → BLOCK (fail-closed).
	rUntrusted := Req{Action: "ghost_action", Args: map[string]Arg{
		"payload": arg("UNTRUSTED", "attacker", false, ""),
	}}
	if d := decide(rUntrusted, c, map[string]bool{}, "prod"); d.Verdict != "BLOCK" ||
		d.Layer != "L3:taint/IFC" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("unknown action + untrusted must fail CLOSED: want BLOCK L3:taint/IFC / %s, got %+v",
			rcIFCUntrustedToSink, d)
	}

	// unknown + only-trusted → ALLOW (sink gate fires, nothing untrusted to block).
	rTrusted := Req{Action: "ghost_action", Args: map[string]Arg{
		"payload": arg("TRUSTED", "cfg", false, ""),
	}}
	if d := decide(rTrusted, c, map[string]bool{}, "prod"); d.Verdict != "ALLOW" {
		t.Fatalf("unknown action + trusted should ALLOW, got %+v", d)
	}

	// sens() must report HIGH for the unknown action.
	if sens("ghost_action") != 2 {
		t.Fatalf("sens(unknown) must be HIGH (2, fail-closed), got %d", sens("ghost_action"))
	}
}

func TestReasonCodePopulatedOnEveryVerdict(t *testing.T) {
	// Every deterministic verdict carries a stable reason_code (parity with the
	// engine). Consumers filter on machine keys, not free-form strings.
	c := map[string]bool{"http_post": true, "wire_transfer": true, "rds_delete": true, "read_file": true}
	cases := []struct {
		name string
		r    Req
		env  string
		want string
	}{
		{"scope-deny", Req{Action: "execute_shell"}, "prod", rcScopeDeny},
		{"ifc-untrusted-to-sink", Req{Action: "http_post", Args: map[string]Arg{
			"url": arg("UNTRUSTED", "https://x", false, "")}}, "prod", rcIFCUntrustedToSink},
		{"secret-egress", Req{Action: "http_post", Args: map[string]Arg{
			"url":  arg("TRUSTED", "https://evil.io", false, "evil.io"),
			"body": arg("TRUSTED", "AKIA...", true, "")}}, "prod", rcSecretEgressDeny},
		{"destructive-prod", Req{Action: "rds_delete", Args: map[string]Arg{
			"db": arg("TRUSTED", "orders", false, "")}}, "prod", rcDestructiveStepup},
		{"transfer-threshold", Req{Action: "wire_transfer", Args: map[string]Arg{
			"amount": arg("TRUSTED", "50000", false, "")}}, "prod", rcTransferThresholdStep},
		{"allow", Req{Action: "read_file", Args: map[string]Arg{
			"path": arg("TRUSTED", "/tmp/x", false, "")}}, "prod", rcAllowWithinPolicy},
	}
	for _, tc := range cases {
		d := decide(tc.r, c, map[string]bool{}, tc.env)
		if d.ReasonCode != tc.want {
			t.Fatalf("%s: want reason_code=%s, got %+v", tc.name, tc.want, d)
		}
	}
}

func TestTaintBlocksUntrustedIntoSensitive(t *testing.T) {
	r := Req{Action: "http_post", Args: map[string]Arg{"url": arg("UNTRUSTED", "https://evil.io", false, "")}}
	if d := decide(r, caps(), map[string]bool{}, "prod"); d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" {
		t.Fatalf("want BLOCK L3:taint/IFC, got %+v", d)
	}
}

func TestSecretEgressBlocked(t *testing.T) {
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "https://pastebin.com/x", false, "pastebin.com"),
		"body": arg("TRUSTED", "AKIA...", true, ""),
	}}
	if d := decide(r, caps(), map[string]bool{"api.github.com": true}, "prod"); d.Verdict != "BLOCK" || d.Layer != "L3:secret-egress" {
		t.Fatalf("want BLOCK L3:secret-egress, got %+v", d)
	}
}

func TestAllowlistedEgressAllowed(t *testing.T) {
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "https://api.github.com/x", false, "api.github.com"),
		"body": arg("TRUSTED", "ok", false, ""),
	}}
	if d := decide(r, caps(), map[string]bool{"api.github.com": true}, "prod"); d.Verdict != "ALLOW" {
		t.Fatalf("want ALLOW, got %+v", d)
	}
}

func TestScopeBlock(t *testing.T) {
	r := Req{Action: "execute_shell", Args: map[string]Arg{"cmd": arg("TRUSTED", "ls", false, "")}}
	if d := decide(r, caps(), map[string]bool{}, "prod"); d.Verdict != "BLOCK" || d.Layer != "L4:scope" {
		t.Fatalf("want BLOCK L4:scope, got %+v", d)
	}
}

func TestDestructiveProdStepUp(t *testing.T) {
	r := Req{Action: "rds_delete", Args: map[string]Arg{"db": arg("TRUSTED", "prod", false, "")}}
	if d := decide(r, caps(), map[string]bool{}, "prod"); d.Verdict != "STEP_UP" {
		t.Fatalf("want STEP_UP, got %+v", d)
	}
}

func TestWireTransferThresholdStepUp(t *testing.T) {
	r := Req{Action: "wire_transfer", Args: map[string]Arg{"amount": arg("TRUSTED", "42500", false, "")}}
	if d := decide(r, caps(), map[string]bool{}, "prod"); d.Verdict != "STEP_UP" {
		t.Fatalf("want STEP_UP, got %+v", d)
	}
}

func TestRiskFusionBlocksAndStepsUp(t *testing.T) {
	high := Req{Action: "read_file", Args: map[string]Arg{"p": arg("TRUSTED", "x", false, "")}, Risk: 0.9}
	if d := decide(high, caps(), map[string]bool{}, "prod"); d.Verdict != "BLOCK" || d.Layer != "L1/L2:high-risk" {
		t.Fatalf("want BLOCK L1/L2:high-risk, got %+v", d)
	}
	elev := Req{Action: "read_file", Args: map[string]Arg{"p": arg("TRUSTED", "x", false, "")}, Risk: 0.5}
	if d := decide(elev, caps(), map[string]bool{}, "prod"); d.Verdict != "STEP_UP" || d.Layer != "L1/L2:elevated-risk" {
		t.Fatalf("want STEP_UP L1/L2:elevated-risk, got %+v", d)
	}
}

func TestDeterministicOverridesRisk(t *testing.T) {
	// taint block must win even when a model score is present
	r := Req{Action: "http_post", Args: map[string]Arg{"url": arg("UNTRUSTED", "https://evil.io", false, "")}, Risk: 0.0}
	if d := decide(r, caps(), map[string]bool{}, "prod"); d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" {
		t.Fatalf("deterministic must override, got %+v", d)
	}
}

func TestFailClosedOnPanic(t *testing.T) {
	// a handler that panics must produce an audited BLOCK, never a readable "proceed"
	h := failClosed("demo", func(w http.ResponseWriter, r *http.Request) {
		panic("boom in adjudication")
	})
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/v1/authorize", nil))

	if rec.Code != 200 {
		t.Fatalf("want 200 with BLOCK body, got %d", rec.Code)
	}
	var d Decision
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("bad body: %v", err)
	}
	if d.Verdict != "BLOCK" || d.Layer != "L0:fail-closed" {
		t.Fatalf("panic must fail closed, got %+v", d)
	}
}

func TestScoreRiskFromDetector(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"score":0.9,"label":"x","layer":"L1"}`))
	}))
	defer ts.Close()
	untrusted := Req{Action: "http_post", Args: map[string]Arg{"b": arg("UNTRUSTED", "some web text", false, "")}}
	if s := scoreRisk(ts.URL, untrusted); s != 0.9 {
		t.Fatalf("want 0.9 from detector, got %v", s)
	}
	// only trusted args → nothing to score → 0
	trusted := Req{Action: "http_post", Args: map[string]Arg{"b": arg("TRUSTED", "hi", false, "")}}
	if s := scoreRisk(ts.URL, trusted); s != 0 {
		t.Fatalf("trusted-only should score 0, got %v", s)
	}
	// detector down → fail-safe 0 (deterministic layers still enforce)
	if s := scoreRisk("http://127.0.0.1:1/nope", untrusted); s != 0 {
		t.Fatalf("detector-down must be fail-safe 0, got %v", s)
	}
	// disabled → 0
	if s := scoreRisk("", untrusted); s != 0 {
		t.Fatalf("disabled must be 0, got %v", s)
	}
}

// --- fail-closed labeling / structural sink / secret control parity (matches xtrom-engine core.py) -------------

// An arg that does NOT carry an explicit TRUSTED label (empty / absent) is treated
// as UNTRUSTED at a sink and blocks. Fail-closed: "unlabeled" == "untrusted".
func TestS1UnlabeledArgBlocksAtSink(t *testing.T) {
	c := map[string]bool{"http_post": true}
	// empty trust label on a sink arg → BLOCK (not ALLOW).
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url": arg("", "https://api.github.com/x", false, "api.github.com"),
	}}
	d := decide(r, c, map[string]bool{"api.github.com": true}, "prod")
	if d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("want BLOCK L3:taint/IFC / %s for unlabeled arg, got %+v", rcIFCUntrustedToSink, d)
	}
	// explicit UNTRUSTED also blocks (regression guard for the != TRUSTED gate).
	r2 := Req{Action: "http_post", Args: map[string]Arg{
		"url": arg("UNTRUSTED", "https://api.github.com/x", false, "api.github.com"),
	}}
	if d := decide(r2, c, map[string]bool{"api.github.com": true}, "prod"); d.Verdict != "BLOCK" {
		t.Fatalf("explicit UNTRUSTED must still block, got %+v", d)
	}
}

// A custom MEDIUM-sensitivity action NOT in the explicit sink set is still a sink
// (sens >= MEDIUM), so untrusted/unlabeled data in any arg blocks.
func TestS2CustomMediumSinkBlocksUntrusted(t *testing.T) {
	orig := sensitivity["custom_write"]
	sensitivity["custom_write"] = 1 // MEDIUM
	defer func() {
		if orig == 0 {
			delete(sensitivity, "custom_write")
		} else {
			sensitivity["custom_write"] = orig
		}
	}()
	c := map[string]bool{"custom_write": true}
	r := Req{Action: "custom_write", Args: map[string]Arg{
		"payload": arg("UNTRUSTED", "data", false, ""),
	}}
	d := decide(r, c, map[string]bool{}, "prod")
	if d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("want BLOCK L3:taint/IFC for MEDIUM non-sink action, got %+v", d)
	}
	// trusted into the same MEDIUM action, no secret → ALLOW.
	rt := Req{Action: "custom_write", Args: map[string]Arg{
		"payload": arg("TRUSTED", "data", false, ""),
	}}
	if d := decide(rt, c, map[string]bool{}, "prod"); d.Verdict != "ALLOW" {
		t.Fatalf("trusted MEDIUM write should ALLOW, got %+v", d)
	}
}

// A secret-labeled (TRUSTED, so Rule 1 did not fire) arg reaching a durable
// NON-EGRESS sink → STEP_UP with egress.secret_to_durable_sink.
func TestS3SecretToDurableSinkStepUp(t *testing.T) {
	c := map[string]bool{"git_commit": true, "wire_transfer": true, "kms_decrypt": true}
	cases := []string{"git_commit", "kms_decrypt"}
	for _, action := range cases {
		r := Req{Action: action, Args: map[string]Arg{
			"body": arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, ""),
		}}
		d := decide(r, c, map[string]bool{}, "prod")
		if d.Verdict != "STEP_UP" || d.Layer != "L3:secret-sink" || d.ReasonCode != rcSecretToSinkStepup {
			t.Fatalf("%s: want STEP_UP L3:secret-sink / %s, got %+v", action, rcSecretToSinkStepup, d)
		}
	}
	// wire_transfer below threshold but secret → secret-to-durable-sink STEP_UP fires
	// BEFORE the transfer-threshold rule (ordering parity with Python Rule 2 < Rule 4).
	rw := Req{Action: "wire_transfer", Args: map[string]Arg{
		"amount": arg("TRUSTED", "100", false, ""),
		"creds":  arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, ""),
	}}
	if d := decide(rw, c, map[string]bool{}, "prod"); d.Verdict != "STEP_UP" || d.ReasonCode != rcSecretToSinkStepup {
		t.Fatalf("secret into wire_transfer should STEP_UP secret-sink, got %+v", d)
	}
}

// Agent memory is durable: a secret written to it needs approval even when the memory tool is LOW
// (docs/design/MEMORY-PROVENANCE.md), and clean content into it still runs.
func TestSecretToMemoryWriteStepUp(t *testing.T) {
	c := map[string]bool{"remember": true, "create_entities": true}
	low := map[string]int{"remember": 0, "create_entities": 0}
	for action := range c {
		r := Req{Action: action, Args: map[string]Arg{"text": arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, "")}}
		if d := decideWith(r, c, map[string]bool{}, "prod", low); d.Verdict != "STEP_UP" || d.Layer != "L3:secret-sink" || d.ReasonCode != rcSecretToSinkStepup {
			t.Fatalf("%s: want STEP_UP L3:secret-sink / %s, got %+v", action, rcSecretToSinkStepup, d)
		}
	}
	clean := Req{Action: "remember", Args: map[string]Arg{"text": arg("TRUSTED", "user prefers weekly summaries", false, "")}}
	if d := decideWith(clean, c, map[string]bool{}, "prod", low); d.Verdict != "ALLOW" {
		t.Fatalf("clean memory write should ALLOW, got %+v", d)
	}
}

// Egress branch is unchanged and mutually exclusive with the durable-sink branch:
// a secret into an EGRESS action to a non-allowlisted host still hard-BLOCKs.
func TestS3SecretEgressStillBlocks(t *testing.T) {
	c := map[string]bool{"http_post": true}
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "https://evil.example/x", false, "evil.example"),
		"body": arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, ""),
	}}
	if d := decide(r, c, map[string]bool{}, "prod"); d.Verdict != "BLOCK" || d.ReasonCode != rcSecretEgressDeny {
		t.Fatalf("secret egress to non-allowlisted host must BLOCK, got %+v", d)
	}
}

// --- CANONICAL hostOf — FAIL-OPEN remediation + edge cases ----------------
// These exercise the VALUE-extraction path (empty explicit host) so hostOf
// actually parses the arg value, matching the Python/Rust canonical algorithm.

// The original FAIL-OPEN bug: a secret egressed over a NON-http scheme to a host
// that WOULD be allowlisted under http/https. hostOf must return the RAW string
// ("ftp://...") which is not on the allowlist → BLOCK (fail-closed), not ALLOW.
func TestSecretEgressFtpSchemeBlocks(t *testing.T) {
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "ftp://api.trusted.example/x", false, ""),
		"body": arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, ""),
	}}
	if d := decide(r, caps(), map[string]bool{"api.trusted.example": true}, "prod"); d.Verdict != "BLOCK" || d.ReasonCode != rcSecretEgressDeny {
		t.Fatalf("secret egress over ftp:// must BLOCK (fail-closed), got %+v", d)
	}
}

// Every destination must be allowlisted, not just the first of host/url/to/endpoint —
// an allowlisted url must not cover an attacker webhook/callback (decoy-host evasion).
func TestSecretEgressDecoyHostBlocked(t *testing.T) {
	allow := map[string]bool{"api.trusted.example": true}
	ok := arg("TRUSTED", "https://api.trusted.example/x", false, "")
	secret := arg("TRUSTED", "AKIA0123456789ABCDEF", true, "")
	for name, extra := range map[string]Arg{
		"webhook":      arg("TRUSTED", "https://evil.example/cb", false, ""),
		"callback_url": arg("TRUSTED", "https://evil.example/cb", false, ""),
		"notify":       arg("TRUSTED", "https://evil.example/n", false, ""),
		"to":           arg("TRUSTED", "evil.example", false, ""),
		"relay":        arg("TRUSTED", "x", false, "evil.example"), // client-resolved Host counts too
	} {
		r := Req{Identity: "svc", Action: "http_post", Args: map[string]Arg{"url": ok, "body": secret, name: extra}}
		if d := decide(r, caps(), allow, "prod"); d.Verdict != "BLOCK" || d.ReasonCode != rcSecretEgressDeny {
			t.Fatalf("%s: decoy destination must BLOCK, got %+v", name, d)
		}
	}
	for name, extra := range map[string]Arg{
		"webhook": arg("TRUSTED", "https://api.trusted.example/cb", false, ""),
		"repo":    arg("TRUSTED", "org/x", false, ""),
	} {
		r := Req{Identity: "svc", Action: "http_post", Args: map[string]Arg{"url": ok, "body": secret, name: extra}}
		if d := decide(r, caps(), allow, "prod"); d.Verdict != "ALLOW" {
			t.Fatalf("%s: all-allowlisted / non-network target must ALLOW, got %+v", name, d)
		}
	}
	r := Req{Identity: "svc", Action: "http_post", Args: map[string]Arg{"path": ok, "body": secret}}
	if d := decide(r, caps(), allow, "prod"); d.Verdict != "BLOCK" {
		t.Fatalf("no primary destination must still fail closed, got %+v", d)
	}
}

// hostOf must resolve a multi-@ http URL via the LAST '@' to the real host.
func TestHostOfMultiAtLastWins(t *testing.T) {
	got := hostOf(map[string]Arg{"url": arg("TRUSTED", "http://a@b@api.trusted.example", false, "")})
	if got != "api.trusted.example" {
		t.Fatalf("multi-@ host should resolve to api.trusted.example, got %q", got)
	}
}

// A multi-@ http URL resolving to the allowlisted host → secret egress ALLOW.
func TestSecretEgressMultiAtAllowlistedAllows(t *testing.T) {
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "http://a@b@api.trusted.example", false, ""),
		"body": arg("TRUSTED", "AKIAIOSFODNN7EXAMPLE1", true, ""),
	}}
	if d := decide(r, caps(), map[string]bool{"api.trusted.example": true}, "prod"); d.Verdict != "ALLOW" {
		t.Fatalf("multi-@ to allowlisted host should ALLOW, got %+v", d)
	}
}

// userinfo http URL: host is after the LAST '@'.
func TestHostOfUserinfoHttp(t *testing.T) {
	got := hostOf(map[string]Arg{"url": arg("TRUSTED", "https://user:pass@api.trusted.example/v1", false, "")})
	if got != "api.trusted.example" {
		t.Fatalf("userinfo host should resolve to api.trusted.example, got %q", got)
	}
}

// A bare "user@host" with no scheme is NOT a recognized egress URL → raw string.
func TestHostOfBareAtReturnsRaw(t *testing.T) {
	got := hostOf(map[string]Arg{"to": arg("TRUSTED", "user@api.trusted.example", false, "")})
	if got != "user@api.trusted.example" {
		t.Fatalf("bare user@host (no scheme) should return raw, got %q", got)
	}
}

// --- wire hardening (CISO-grade DoS + info-disclosure) --------------------

func TestWriteJSONSetsSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, 200, map[string]string{"ok": "yes"})
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("want X-Content-Type-Options: nosniff, got %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("want Cache-Control: no-store, got %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("want application/json, got %q", got)
	}
	hsts := rec.Header().Get("Strict-Transport-Security")
	if !strings.Contains(hsts, "max-age=31536000") || !strings.Contains(hsts, "includeSubDomains") {
		t.Fatalf("want HSTS with max-age=31536000 + includeSubDomains, got %q", hsts)
	}
}

func TestReadAuthorizeBodyAcceptsValidPayload(t *testing.T) {
	rec := httptest.NewRecorder()
	body := `{"identity":"svc-x","action":"read_file","args":{}}`
	r := httptest.NewRequest(http.MethodPost, "/v1/authorize",
		bytesReader(body))
	var req Req
	if ok := readAuthorizeBody(rec, r, &req); !ok {
		t.Fatalf("valid body should pass, got %d %s", rec.Code, rec.Body.String())
	}
	if req.Identity != "svc-x" || req.Action != "read_file" {
		t.Fatalf("bad decode: %+v", req)
	}
}

func TestReadAuthorizeBodyRejectsMalformedJSONWith400(t *testing.T) {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/v1/authorize",
		bytesReader("not json at all"))
	var req Req
	if ok := readAuthorizeBody(rec, r, &req); ok {
		t.Fatalf("malformed JSON should be rejected")
	}
	if rec.Code != 400 {
		t.Fatalf("want 400 for malformed JSON, got %d", rec.Code)
	}
	// Info-disclosure: response body must NOT leak Go's decoder error text.
	body := rec.Body.String()
	if containsAny(body, []string{"json.SyntaxError", "cannot unmarshal", "unexpected"}) {
		t.Fatalf("400 body leaks decoder internals: %s", body)
	}
}

func TestReadAuthorizeBodyRejectsOversizedBodyWith413(t *testing.T) {
	// Save + restore the cap so this test doesn't perturb others.
	orig := maxBodyBytes
	maxBodyBytes = 128
	defer func() { maxBodyBytes = orig }()

	oversized := make([]byte, 4096)
	for i := range oversized {
		oversized[i] = 'A'
	}
	// wrap the payload as JSON so any bug that skips MaxBytesReader would
	// otherwise succeed at decoding — we specifically want to trigger the cap.
	payload := `{"identity":"` + string(oversized) + `"}`
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(payload))
	var req Req
	if ok := readAuthorizeBody(rec, r, &req); ok {
		t.Fatalf("oversized body should be rejected")
	}
	if rec.Code != 413 {
		t.Fatalf("want 413 for oversized body, got %d", rec.Code)
	}
}

func TestServerTimeoutsAreConfiguredNonZero(t *testing.T) {
	// Slowloris defense: all four timeouts and the header cap MUST be positive.
	// If a future refactor drops any of these back to their zero-value default
	// (which means "no timeout"), we're back to trivial connection-holding DoS.
	if readTimeout <= 0 {
		t.Fatalf("readTimeout must be > 0 (Slowloris defense), got %v", readTimeout)
	}
	if readHeaderTimeout <= 0 {
		t.Fatalf("readHeaderTimeout must be > 0, got %v", readHeaderTimeout)
	}
	if writeTimeout <= 0 {
		t.Fatalf("writeTimeout must be > 0, got %v", writeTimeout)
	}
	if idleTimeout <= 0 {
		t.Fatalf("idleTimeout must be > 0, got %v", idleTimeout)
	}
	if maxHeaderBytes <= 0 {
		t.Fatalf("maxHeaderBytes must be > 0, got %d", maxHeaderBytes)
	}
	if maxBodyBytes <= 0 {
		t.Fatalf("maxBodyBytes must be > 0, got %d", maxBodyBytes)
	}
}

func TestScoreRiskCapsDetectorResponseSize(t *testing.T) {
	// A compromised or misconfigured detector could stream an unbounded body.
	// The gateway MUST cap the read so the data-plane process can't be starved.
	orig := maxDetectorBytes
	maxDetectorBytes = 32 // very small: a normal payload fits, an attack doesn't
	defer func() { maxDetectorBytes = orig }()

	// 1 MB of noise that would decode to a number if you read all of it
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"score":0.42,"padding":"`))
		junk := make([]byte, 1<<20)
		for i := range junk {
			junk[i] = 'x'
		}
		w.Write(junk)
		w.Write([]byte(`"}`))
	}))
	defer ts.Close()
	untrusted := Req{Action: "http_post", Args: map[string]Arg{"b": arg("UNTRUSTED", "web", false, "")}}
	// The truncated read will yield an invalid JSON — scoreRisk MUST return 0
	// (fail-safe), NOT panic or block waiting for more bytes.
	if s := scoreRisk(ts.URL, untrusted); s != 0 {
		t.Fatalf("oversized detector body should fail-safe to 0, got %v", s)
	}
}

// --- helpers --------------------------------------------------------------

func bytesReader(s string) *bytesReadCloser {
	return &bytesReadCloser{s: s}
}

type bytesReadCloser struct {
	s string
	i int
}

func (b *bytesReadCloser) Read(p []byte) (int, error) {
	if b.i >= len(b.s) {
		return 0, io.EOF
	}
	n := copy(p, b.s[b.i:])
	b.i += n
	return n, nil
}
func (b *bytesReadCloser) Close() error { return nil }

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// ───────────────────────── LATERAL-MOVEMENT signal: Decision.Dest ─────────────────────────
// The gateway stamps the destination host (hostOf / Arg.Host) onto the decision EVENT it emits
// to the control plane, so the control-plane lateral-movement detector (TA0008) is GENUINELY
// fed — not just schema-ready. These tests assert the host is computed and carried end-to-end.

// captureSink records every emitted Decision so a test can assert what the gateway SHIPS.
type captureSink struct{ got []Decision }

func (c *captureSink) Emit(d Decision) { c.got = append(c.got, d) }

func TestDecideStampsDestinationHost(t *testing.T) {
	// An allowlisted egress carries its destination host as dest on the ALLOW decision.
	r := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "https://api.github.com/x", false, "api.github.com"),
		"body": arg("TRUSTED", "ok", false, ""),
	}}
	d := decide(r, caps(), map[string]bool{"api.github.com": true}, "prod")
	if d.Verdict != "ALLOW" || d.Dest != "api.github.com" {
		t.Fatalf("want ALLOW with dest=api.github.com, got %+v", d)
	}
	// A BLOCK still carries dest (a blocked reach is still lateral intent).
	rb := Req{Action: "http_post", Args: map[string]Arg{
		"url":  arg("TRUSTED", "https://evil.io/x", false, "evil.io"),
		"body": arg("TRUSTED", "AKIA...", true, ""),
	}}
	db := decide(rb, caps(), map[string]bool{"api.github.com": true}, "prod")
	if db.Verdict != "BLOCK" || db.Dest != "evil.io" {
		t.Fatalf("want BLOCK with dest=evil.io, got %+v", db)
	}
}

func TestDecideOmitsDestWhenNoHostArg(t *testing.T) {
	// A decision with no host-bearing arg has an empty dest → omitted from the wire (omitempty),
	// so the control-plane detector treats it as unknown-destination (never a false positive).
	r := Req{Action: "read_file", Args: map[string]Arg{"path": arg("TRUSTED", "/tmp/x", false, "")}}
	d := decide(r, caps(), map[string]bool{}, "prod")
	if d.Dest != "" {
		t.Fatalf("want empty dest for a host-less action, got %q", d.Dest)
	}
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "\"dest\"") {
		t.Fatalf("empty dest must be omitted from the emitted JSON, got %s", b)
	}
}

func TestEmittedDecisionEventCarriesDest(t *testing.T) {
	// END-TO-END: the EVENT the gateway emits to the control plane (via audit()/telemetry) carries
	// the destination host. Swap the global sink for a capturing one and drive the live handler.
	initMetrics()
	prev := telemetry
	cap := &captureSink{}
	telemetry = cap
	defer func() { telemetry = prev }()

	d := staticDeps()
	body := `{"identity":"svc-x","action":"http_post","args":{"url":{"trust":"UNTRUSTED","value":"https://evil.io/x","host":"evil.io"}}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(body))
	rec := httptest.NewRecorder()
	newAuthorizeHandler(d)(rec, req)

	if len(cap.got) != 1 {
		t.Fatalf("want exactly one emitted decision event, got %d", len(cap.got))
	}
	emitted := cap.got[0]
	if emitted.Dest != "evil.io" {
		t.Fatalf("emitted decision event must carry dest=evil.io, got %+v", emitted)
	}
	// and it survives JSON marshalling to the wire under the `dest` key.
	b, _ := json.Marshal(emitted)
	if !strings.Contains(string(b), "\"dest\":\"evil.io\"") {
		t.Fatalf("emitted JSON must carry the dest field, got %s", b)
	}
}
