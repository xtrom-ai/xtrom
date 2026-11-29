package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tokenLine(identity, token string) string {
	h := sha256.Sum256([]byte(token))
	return identity + " " + hex.EncodeToString(h[:]) + "\n"
}

func writeTokens(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func authorizeReq(identity, token string) *http.Request {
	body := `{"identity":"` + identity + `","action":"read_file","args":{"path":{"trust":"TRUSTED","value":"/tmp/x"}}}`
	r := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

// The real handler behind the real gate, as main() wires it.
func gated(t *testing.T, a *inboundAuth, d authzDeps, r *http.Request) (*httptest.ResponseRecorder, Decision) {
	t.Helper()
	h := requireInbound(a, newAuthorizeHandler(d))
	return serve(h.ServeHTTP, r)
}

func TestInbound_RefusesMissingAndUnknownTokens(t *testing.T) {
	initMetrics()
	a, err := loadInboundAuth(writeTokens(t, "# agents\n"+tokenLine("svc-a", "tok-a")))
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"", "tok-wrong"} {
		rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", tok))
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("token %q: want 401 with a challenge, got %d", tok, rec.Code)
		}
	}
	rec, dec := gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-a"))
	if rec.Code != 200 || dec.Identity != "svc-a" || dec.Verdict != "ALLOW" {
		t.Fatalf("valid token: want 200 ALLOW for svc-a, got %d %+v", rec.Code, dec)
	}
}

func TestInbound_TokenDecidesTheAgent(t *testing.T) {
	initMetrics()
	a, _ := loadInboundAuth(writeTokens(t, tokenLine("svc-a", "tok-a")+tokenLine("svc-b", "tok-b")))
	// no identity in the body → the token's agent
	_, dec := gated(t, a, staticDeps(), authorizeReq("", "tok-b"))
	if dec.Identity != "svc-b" {
		t.Fatalf("want identity from the token, got %+v", dec)
	}
	// svc-a's token claiming svc-b → refused and audited, never decided as svc-b
	rec, dec := gated(t, a, staticDeps(), authorizeReq("svc-b", "tok-a"))
	if rec.Code != 403 || dec.Verdict != "BLOCK" || dec.ReasonCode != "inbound.identity_mismatch" ||
		dec.Identity != "svc-a" || dec.ClaimedIdentity != "svc-b" || dec.ID == "" {
		t.Fatalf("want an audited 403 BLOCK recorded as svc-a, got %d %+v", rec.Code, dec)
	}
}

// Without caller authentication a gateway serves one agent: a name in the body can't choose another agent's
// policy or approvals (design/GATEWAY-FLEET.md §2). It is kept as a claim only.
func TestInbound_WithoutTokensTheGatewayServesItsOwnAgent(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.agent = "svc-gw"
	_, dec := serve(newAuthorizeHandler(d), authorizeReq("svc-other", ""))
	if dec.Identity != "svc-gw" || dec.ClaimedIdentity != "svc-other" {
		t.Fatalf("want the gateway's agent, with the body's name as a claim, got %+v", dec)
	}
	// Standalone (no agent configured, local runs): the body's name stands, as before.
	_, dec = serve(newAuthorizeHandler(staticDeps()), authorizeReq("svc-other", ""))
	if dec.Identity != "svc-other" || dec.ClaimedIdentity != "" {
		t.Fatalf("standalone keeps the body identity, got %+v", dec)
	}
}

func TestInbound_WithoutSettingsBehaviourIsUnchanged(t *testing.T) {
	initMetrics()
	rec, dec := gated(t, nil, staticDeps(), authorizeReq("svc-x", ""))
	if rec.Code != 200 || dec.Identity != "svc-x" || dec.ClaimedIdentity != "" {
		t.Fatalf("no inbound auth, no agent: want the body identity as before, got %d %+v", rec.Code, dec)
	}
}

func TestInbound_BadFilesFailClosedAndRotationNeverOpensTheGate(t *testing.T) {
	for name, body := range map[string]string{"empty": "# nothing\n", "bad hash": "svc-a abc\n", "extra": "a b c\n"} {
		if _, err := loadInboundAuth(writeTokens(t, body)); err == nil {
			t.Fatalf("%s: want a load error (refuse to start)", name)
		}
	}
	if _, err := loadInboundAuth(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file: want a load error")
	}
	initMetrics()
	p := writeTokens(t, tokenLine("svc-a", "tok-a"))
	a, _ := loadInboundAuth(p)
	// rotate: a new token replaces the old one, picked up without a restart
	_ = os.WriteFile(p, []byte(tokenLine("svc-a", "tok-new")), 0o600)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(p, future, future)
	a.lastCheck = time.Time{}
	if rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-new")); rec.Code != 200 {
		t.Fatalf("rotated token: want 200, got %d", rec.Code)
	}
	if rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-a")); rec.Code != 401 {
		t.Fatalf("old token after rotation: want 401, got %d", rec.Code)
	}
	// a broken file after start keeps the last good set: neither open nor down
	_ = os.WriteFile(p, []byte("garbage\n"), 0o600)
	later := time.Now().Add(4 * time.Second)
	_ = os.Chtimes(p, later, later)
	a.lastCheck = time.Time{}
	if rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-new")); rec.Code != 200 {
		t.Fatalf("bad rotation: want the last good tokens kept, got %d", rec.Code)
	}
	if rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", "")); rec.Code != 401 {
		t.Fatalf("bad rotation must not open the gate, got %d", rec.Code)
	}
}

func TestInbound_GatesTheMCPProxyToo(t *testing.T) {
	initMetrics()
	a, _ := loadInboundAuth(writeTokens(t, tokenLine("svc-a", "tok-a")))
	reached := false
	h := requireInbound(a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = inboundIdentity(r) == "svc-a"
		w.WriteHeader(200)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytesReader(`{}`)))
	if rec.Code != 401 || reached {
		t.Fatalf("unauthenticated MCP call must not reach the proxy, got %d", rec.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/mcp", bytesReader(`{}`))
	r.Header.Set("Authorization", "bearer tok-a")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 || !reached {
		t.Fatalf("authenticated MCP call: want it through with its agent, got %d", rec.Code)
	}
}
