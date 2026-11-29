package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Agents sign in with the company's identity provider (design/IDP-AGENT-IDENTITY.md).

const (
	testIss = "https://login.example.test/tenant/v2.0"
	testAud = "https://gw.payments.example.test"
)

type idpKeys struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

func newIdPKeys(t *testing.T) idpKeys {
	t.Helper()
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return idpKeys{rsa: r, ec: e}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwks publishes both keys the way an IdP does.
func (k idpKeys) jwks() []byte {
	pad := func(b []byte) []byte { out := make([]byte, 32); copy(out[32-len(b):], b); return out }
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "RSA", "kid": "rsa-1", "use": "sig", "n": b64(k.rsa.N.Bytes()), "e": b64(big.NewInt(int64(k.rsa.E)).Bytes())},
		{"kty": "EC", "kid": "ec-1", "crv": "P-256", "x": b64(pad(k.ec.X.Bytes())), "y": b64(pad(k.ec.Y.Bytes()))},
	}})
	return b
}

func (k idpKeys) verifier(t *testing.T) *idpVerifier {
	t.Helper()
	keys, err := parseJWKS(k.jwks())
	if err != nil {
		t.Fatal(err)
	}
	v := newIdPVerifier()
	v.set(&idpIssuer{Issuer: testIss, Audience: testAud, Claims: defaultClaims,
		Agents: map[string]string{"app-payments": "payments-agent", "0oa-okta-client": "okta-agent"}, keys: keys})
	return v
}

// mint signs claims with alg using the matching key; claims override the defaults.
func (k idpKeys) mint(t *testing.T, alg, kid string, over map[string]any, header map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	c := map[string]any{"iss": testIss, "aud": testAud, "azp": "app-payments", "iat": now, "nbf": now, "exp": now + 3600}
	for key, val := range over {
		if val == nil {
			delete(c, key)
		} else {
			c[key] = val
		}
	}
	h := map[string]any{"alg": alg, "kid": kid, "typ": "JWT"}
	for key, val := range header {
		h[key] = val
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	signing := b64(hb) + "." + b64(cb)
	d := sha256.Sum256([]byte(signing))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, d[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, k.ec, d[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "HS256": // the classic confusion: the public key used as an HMAC secret
		m := hmac.New(sha256.New, k.jwks())
		m.Write([]byte(signing))
		sig = m.Sum(nil)
	case "none":
		sig = nil
	}
	return signing + "." + b64(sig)
}

func TestIdP_ValidTokensMapToTheirAgent(t *testing.T) {
	k := newIdPKeys(t)
	v := k.verifier(t)
	for _, c := range []struct {
		alg, kid string
		over     map[string]any
		want     string
	}{
		{"RS256", "rsa-1", nil, "payments-agent"},
		{"PS256", "rsa-1", nil, "payments-agent"},
		{"ES256", "ec-1", nil, "payments-agent"},
		{"RS256", "rsa-1", map[string]any{"azp": nil, "appid": "app-payments"}, "payments-agent"},             // Entra v1
		{"RS256", "rsa-1", map[string]any{"azp": nil, "cid": "0oa-okta-client"}, "okta-agent"},                // Okta
		{"RS256", "rsa-1", map[string]any{"aud": []string{"api://other", testAud}}, "payments-agent"},         // aud list
		{"RS256", "rsa-1", map[string]any{"iat": nil, "nbf": nil}, "payments-agent"},                          // optional claims
		{"RS256", "rsa-1", map[string]any{"exp": time.Now().Add(-30 * time.Second).Unix()}, "payments-agent"}, // within skew
		// Okta client credentials: scp with sub = cid. Entra app-only: roles, no scp.
		{"RS256", "rsa-1", map[string]any{"azp": nil, "cid": "0oa-okta-client", "sub": "0oa-okta-client", "scp": []string{"mcp"}}, "okta-agent"},
		{"RS256", "rsa-1", map[string]any{"roles": []string{"Agent.Invoke"}, "sub": "sp-object-id"}, "payments-agent"},
	} {
		agent, iss, err := v.verify(k.mint(t, c.alg, c.kid, c.over, map[string]any{"typ": "at+jwt"}))
		if err != nil || agent != c.want || iss != testIss {
			t.Errorf("%s %v: agent=%q iss=%q err=%v, want %q", c.alg, c.over, agent, iss, err, c.want)
		}
	}
}

func TestIdP_RefusesEveryClassicMistake(t *testing.T) {
	k := newIdPKeys(t)
	v := k.verifier(t)
	refetched := ""
	v.refetch = func(iss string) { refetched = iss }
	now := time.Now().Unix()
	cases := map[string]string{
		"alg none":           k.mint(t, "none", "rsa-1", nil, nil),
		"HS256 with pub key": k.mint(t, "HS256", "rsa-1", nil, nil),
		"wrong issuer":       k.mint(t, "RS256", "rsa-1", map[string]any{"iss": "https://evil.example.test"}, nil),
		"issuer prefix":      k.mint(t, "RS256", "rsa-1", map[string]any{"iss": testIss + "/x"}, nil),
		"wrong audience":     k.mint(t, "RS256", "rsa-1", map[string]any{"aud": "https://other-api.example.test"}, nil),
		"no audience":        k.mint(t, "RS256", "rsa-1", map[string]any{"aud": nil}, nil),
		"expired":            k.mint(t, "RS256", "rsa-1", map[string]any{"exp": now - 600}, nil),
		"no expiry":          k.mint(t, "RS256", "rsa-1", map[string]any{"exp": nil}, nil),
		"not yet valid":      k.mint(t, "RS256", "rsa-1", map[string]any{"nbf": now + 600}, nil),
		"issued in future":   k.mint(t, "RS256", "rsa-1", map[string]any{"iat": now + 600}, nil),
		"lifetime over 24 h": k.mint(t, "RS256", "rsa-1", map[string]any{"exp": now + 25*3600}, nil),
		"ID token":           k.mint(t, "RS256", "rsa-1", map[string]any{"nonce": "n-1"}, nil),
		"ID token typ":       k.mint(t, "RS256", "rsa-1", nil, map[string]any{"typ": "id_token+jwt"}),
		"unlinked client":    k.mint(t, "RS256", "rsa-1", map[string]any{"azp": "app-unknown"}, nil),
		"no client claim":    k.mint(t, "RS256", "rsa-1", map[string]any{"azp": nil}, nil),
		"RSA alg on EC key":  k.mint(t, "RS256", "ec-1", nil, nil),
		"no kid":             k.mint(t, "RS256", "", nil, nil),
		"garbage":            "a.b.c",
		"not three segments": "abc.def",
	}
	for name, tok := range cases {
		if a, _, err := v.verify(tok); err == nil {
			t.Errorf("%s: accepted as %q", name, a)
		}
	}
	// Tampering after signing: change the client in the payload, keep the signature.
	good := strings.Split(k.mint(t, "RS256", "rsa-1", nil, nil), ".")
	var c map[string]any
	pb, _ := base64.RawURLEncoding.DecodeString(good[1])
	_ = json.Unmarshal(pb, &c)
	c["azp"] = "0oa-okta-client"
	nb, _ := json.Marshal(c)
	if _, _, err := v.verify(good[0] + "." + b64(nb) + "." + good[2]); err == nil {
		t.Error("a payload changed after signing must be refused")
	}
	// Key rotation: an unknown kid asks for fresh keys and is refused meanwhile.
	if _, _, err := v.verify(k.mint(t, "RS256", "rsa-2", nil, nil)); err != errIdPUnknownKey || refetched != testIss {
		t.Errorf("unknown kid: err=%v refetched=%q", err, refetched)
	}
}

func TestIdP_JWKSParsingSkipsWhatItCannotUse(t *testing.T) {
	if _, err := parseJWKS([]byte(`{"keys":[{"kty":"oct","kid":"x","k":"c2VjcmV0"},{"kty":"RSA","kid":"small","n":"AQAB","e":"AQAB"}]}`)); err == nil {
		t.Error("symmetric and undersized keys must not be usable")
	}
	if _, err := parseJWKS([]byte(`{"keys":[{"kty":"EC","kid":"off","crv":"P-256","x":"AQ","y":"AQ"}]}`)); err == nil {
		t.Error("an off-curve point must be skipped")
	}
}

// Through the real gate and handler, with a hashed-token list in force too.
func TestIdP_GateAdmitsIdPTokensAndNeverFallsThrough(t *testing.T) {
	initMetrics()
	k := newIdPKeys(t)
	bad := k.mint(t, "RS256", "rsa-1", map[string]any{"aud": "https://other-api.example.test"}, nil)
	// The hashed list even contains the bad JWT verbatim: it must still be refused (judged only as a JWT).
	a, err := loadInboundAuth(writeTokens(t, tokenLine("svc-a", "tok-a")+"\n"+tokenLine("payments-agent", bad)))
	if err != nil {
		t.Fatal(err)
	}
	a.idp = k.verifier(t)
	a.resourceMetadata = "https://gw.payments.example.test/.well-known/oauth-protected-resource"

	rec, dec := gated(t, a, staticDeps(), authorizeReq("", k.mint(t, "ES256", "ec-1", nil, nil)))
	if rec.Code != 200 || dec.Identity != "payments-agent" || dec.Auth != "idp" {
		t.Fatalf("valid IdP token: want 200 as payments-agent via idp, got %d %+v", rec.Code, dec)
	}
	rec, dec = gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-a"))
	if rec.Code != 200 || dec.Auth != "token" {
		t.Fatalf("hashed tokens keep working: %d %+v", rec.Code, dec)
	}
	rec, _ = gated(t, a, staticDeps(), authorizeReq("", bad))
	if rec.Code != 401 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `resource_metadata="https://gw.payments.example.test/`) {
		t.Fatalf("a JWT that fails must be refused with the sign-in hint, never matched as a hashed token: %d %q",
			rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	rec, _ = gated(t, a, staticDeps(), authorizeReq("someone-else", k.mint(t, "RS256", "rsa-1", nil, nil)))
	if rec.Code != 403 {
		t.Fatalf("a body naming another agent than the token's must be refused, got %d", rec.Code)
	}

	w := httptest.NewRecorder()
	protectedResourceMetadata(a.idp)(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	var md map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &md)
	if md["resource"] != testAud || len(md["authorization_servers"].([]any)) != 1 {
		t.Fatalf("protected resource metadata: %s", w.Body.String())
	}
}

func TestIdP_EnvConfigurationIsValidated(t *testing.T) {
	env := func(kv map[string]string) func(k, d string) string {
		return func(k, d string) string {
			if v, ok := kv[k]; ok {
				return v
			}
			return d
		}
	}
	if v, err := loadEnvIdP(env(map[string]string{}), nil); v != nil || err != nil {
		t.Fatal("no issuer: no verifier, no error")
	}
	for _, kv := range []map[string]string{
		{"XTROM_INBOUND_ISSUER": testIss}, // no audience / jwks
		{"XTROM_INBOUND_ISSUER": testIss, "XTROM_INBOUND_AUDIENCE": testAud, "XTROM_INBOUND_JWKS_URL": "http://x"},  // plaintext jwks
		{"XTROM_INBOUND_ISSUER": testIss, "XTROM_INBOUND_AUDIENCE": testAud, "XTROM_INBOUND_JWKS_URL": "https://x"}, // no map
	} {
		if _, err := loadEnvIdP(env(kv), nil); err == nil {
			t.Errorf("%v must be refused (the gateway refuses to start)", kv)
		}
	}
	if m := parseAgentMap(" app-1 = agent-1 , bad, =x, app-2=agent-2"); len(m) != 2 || m["app-1"] != "agent-1" {
		t.Errorf("map parse: %v", m)
	}
}

// Console-managed sign-in: issuers, links and keys arrive only in the verified directive; a restart while
// Xtrom is unreachable restores sign-in (and only sign-in) from the kept directive.
func TestIdP_ManagedSigninComesOnlyFromTheVerifiedDirective(t *testing.T) {
	initMetrics()
	sk, pemText := testKey(t)
	pv := verifierFromPEM(t, pemText)
	idk := newIdPKeys(t)
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	_ = json.Unmarshal(idk.jwks(), &jwks)
	signin := []map[string]any{{"issuer": testIss, "audience": testAud, "claims": []string{"azp"},
		"agents": map[string]string{"app-payments": "payments-agent"}, "keys": jwks.Keys}}
	base := time.Now().Unix() - 3600 // directives are re-signed hourly: realistic signing times
	directiveWith := func(signedAt int64, s any) *signedBundle {
		p := map[string]any{"schema": directiveSchema, "tenant": "demo", "enforcement_enabled": true,
			"enforcement_kill_expires_at": nil, "workspace_mode": map[string]any{"mode": "enforce", "expires_at": nil},
			"signed_at": signedAt}
		if s != nil {
			p["agent_signin"] = s
		}
		b, _ := json.Marshal(p)
		return es256(t, sk, b)
	}
	var body []byte
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	serve := func(d *signedBundle, plainSignin any) {
		body, _ = json.Marshal(map[string]any{"tenant": "demo", "settings": map[string]any{"agent_signin": plainSignin},
			"directive": d})
	}
	tok := idk.mint(t, "RS256", "rsa-1", nil, nil)

	// Sign-in in the plain response but not in the directive: never applied.
	serve(directiveWith(base+100, nil), signin)
	c, _ := NewSettingsCache(srv.URL, "demo", "", time.Minute, time.Hour, pv)
	idp := newIdPVerifier()
	c.SetSigninHook(idp.replaceAll)
	if _, _, err := idp.verify(tok); err == nil {
		t.Fatal("sign-in must come only from the signed directive")
	}
	// In the verified directive: tokens from that issuer now admit their agent.
	c.signinFile = t.TempDir() + "/directive.json"
	serve(directiveWith(base+200, signin), nil)
	_ = c.Refresh()
	if a, _, err := idp.verify(tok); err != nil || a != "payments-agent" {
		t.Fatalf("managed sign-in: agent=%q err=%v", a, err)
	}
	// Removed in the console: refused again.
	serve(directiveWith(base+300, nil), nil)
	_ = c.Refresh()
	if _, _, err := idp.verify(tok); err == nil {
		t.Fatal("an issuer removed in the console must stop admitting tokens")
	}
	// Restart while Xtrom is down: sign-in comes back from the kept directive, re-verified.
	serve(directiveWith(base+400, signin), nil)
	_ = c.Refresh()
	up = false
	c2, _ := NewSettingsCache(srv.URL, "demo", "", time.Minute, time.Hour, pv)
	c2.signinFile = c.signinFile
	if err := c2.loadSigninFile(); err != nil {
		t.Fatal(err)
	}
	idp2 := newIdPVerifier()
	c2.SetSigninHook(idp2.replaceAll)
	if a, _, err := idp2.verify(tok); err != nil || a != "payments-agent" {
		t.Fatalf("restart offline: agent=%q err=%v", a, err)
	}
	// A kept directive under another key (tampered) is not loaded.
	_, otherPEM := testKey(t)
	c3, _ := NewSettingsCache(srv.URL, "demo", "", time.Minute, time.Hour, verifierFromPEM(t, otherPEM))
	c3.signinFile = c.signinFile
	if err := c3.loadSigninFile(); err == nil {
		t.Fatal("a kept directive that doesn't verify must not be loaded")
	}
	// Rollback: a genuinely signed directive from 8 days ago (when a client was still linked) written back with
	// a fresh fetch time. Its age counts from the signature, so it is refused.
	old, _ := json.Marshal(keptDirective{FetchedAt: time.Now().Unix(), Directive: directiveWith(time.Now().Add(-8*24*time.Hour).Unix(), signin)})
	_ = os.WriteFile(c.signinFile, old, 0o600)
	c4, _ := NewSettingsCache(srv.URL, "demo", "", time.Minute, time.Hour, pv)
	c4.signinFile = c.signinFile
	if err := c4.loadSigninFile(); err == nil {
		t.Fatal("an old signed directive with a fresh fetch time must not be loaded")
	}
}

// A person signed in to the agent's application is not the agent (design/IDP-AGENT-IDENTITY.md).
func TestIdP_APersonsTokenThroughTheAgentsAppIsRefused(t *testing.T) {
	k := newIdPKeys(t)
	v := k.verifier(t)
	for name, over := range map[string]map[string]any{
		"entra delegated":  {"scp": "Agent.Invoke", "sub": "user-object-id"},
		"okta user":        {"azp": nil, "cid": "0oa-okta-client", "uid": "00u-person", "sub": "alice@example.com", "scp": []string{"mcp"}},
		"okta user no scp": {"azp": nil, "cid": "0oa-okta-client", "uid": "00u-person"},
	} {
		if agent, _, err := v.verify(k.mint(t, "RS256", "rsa-1", over, nil)); err == nil {
			t.Errorf("%s: accepted as %q", name, agent)
		}
	}
}

// Amazon Cognito (AgentCore's default sign-in): access tokens carry no aud. Shapes as recorded from a live pool.
func TestIdP_CognitoAccessTokensWithoutAudience(t *testing.T) {
	const pool = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_AbC123xyz"
	k := newIdPKeys(t)
	keys, _ := parseJWKS(k.jwks())
	v := newIdPVerifier()
	v.set(&idpIssuer{Issuer: pool, Audience: "xtrom-gateway", Claims: []string{"client_id"},
		Agents: map[string]string{"7app": "agentcore-demo"}, keys: keys})
	app := map[string]any{"iss": pool, "aud": nil, "azp": nil, "client_id": "7app", "sub": "7app",
		"token_use": "access", "scope": "xtrom-gateway/invoke"}
	with := func(over map[string]any) map[string]any {
		m := map[string]any{}
		for k, x := range app {
			m[k] = x
		}
		for k, x := range over {
			m[k] = x
		}
		return m
	}
	if a, _, err := v.verify(k.mint(t, "RS256", "rsa-1", app, map[string]any{"typ": nil})); err != nil || a != "agentcore-demo" {
		t.Fatalf("client-credentials access token for this resource server: agent=%q err=%v", a, err)
	}
	for name, over := range map[string]map[string]any{
		"another resource server": {"scope": "other-api/invoke"},
		"an id token":             {"token_use": "id"},
		"a person's token":        {"sub": "6f2c-user-uuid", "username": "alice"},
		"no client_id":            {"client_id": nil},
		"a prefix lookalike":      {"scope": "xtrom-gateway-evil/invoke"},
	} {
		if a, _, err := v.verify(k.mint(t, "RS256", "rsa-1", with(over), nil)); err == nil {
			t.Errorf("%s: accepted as %q", name, a)
		}
	}
	// The configured audience may also be the app client ID itself.
	v.set(&idpIssuer{Issuer: pool, Audience: "7app", Claims: []string{"client_id"},
		Agents: map[string]string{"7app": "agentcore-demo"}, keys: keys})
	if _, _, err := v.verify(k.mint(t, "RS256", "rsa-1", with(map[string]any{"scope": "anything/x"}), nil)); err != nil {
		t.Fatalf("audience = client ID: %v", err)
	}
	// Outside Cognito, a missing aud is still refused.
	if _, _, err := k.verifier(t).verify(k.mint(t, "RS256", "rsa-1", map[string]any{"aud": nil, "scope": testAud + "/x"}, nil)); err == nil {
		t.Fatal("a non-Cognito token without aud must be refused")
	}
}
