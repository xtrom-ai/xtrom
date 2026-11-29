package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func payloadFor(tenant, agent string, version, signedAt int64, caps []string, ov map[string]string) []byte {
	b, _ := json.Marshal(map[string]any{
		"schema_version": 2, "tenant": tenant, "agent": agent, "version": version,
		"capabilities": caps, "allowlist_hosts": []string{}, "env": "prod",
		"sensitivity_overrides": ov, "signed_at": signedAt,
	})
	return b
}

func es256(t *testing.T, k *ecdsa.PrivateKey, payload []byte) *signedBundle {
	t.Helper()
	d := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return &signedBundle{Payload: base64.StdEncoding.EncodeToString(payload), Kid: "kms-1", Alg: "ES256",
		Sig: base64.StdEncoding.EncodeToString(sig)}
}

// serveSigned makes the fake control plane serve a signed bundle; `legacyCaps` are the unsigned
// top-level fields (what an attacker editing the response in transit would change).
func (f *fakeControlPlane) serveSigned(sb *signedBundle, legacyCaps []string) {
	b, _ := json.Marshal(map[string]any{"policy": map[string]any{
		"tenant": "demo", "agent": "svc-x", "version": 1, "capabilities": legacyCaps, "signed_bundle": sb,
	}})
	body := string(b)
	f.swap.Store(func() (int, string) { return 200, body })
}

func verifierFromPEM(t *testing.T, pemText string) policyVerifier {
	t.Helper()
	v, err := loadPolicyVerifier(func(k, d string) string {
		if k == "XTROM_POLICY_VERIFY_KEY" {
			return pemText
		}
		return d
	})
	if err != nil || v == nil {
		t.Fatalf("verifier: %v", err)
	}
	return v
}

func TestVerifiedCache_EnforcesSignedPayloadNotOuterFields(t *testing.T) {
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	// Outer (unsigned) caps claim execute_shell; the signed payload grants only read_file.
	f.serveSigned(es256(t, k, payloadFor("demo", "svc-x", 7, 100, []string{"read_file"},
		map[string]string{"my_tool": "LOW"})), []string{"read_file", "execute_shell"})
	c, err := NewVerifiedPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour, verifierFromPEM(t, pub))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	caps, v, ok := c.Get()
	if !ok || v != "7" || !caps["read_file"] || caps["execute_shell"] {
		t.Fatalf("caps=%v v=%q ok=%v", caps, v, ok)
	}
	if c.Sensitivity()["my_tool"] != 0 {
		t.Fatalf("override not loaded: %v", c.Sensitivity())
	}
}

func TestVerifiedCache_RejectsTamperUnsignedAndKeepsLastGood(t *testing.T) {
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	f.serveSigned(es256(t, k, payloadFor("demo", "svc-x", 1, 100, []string{"read_file"}, nil)), nil)
	c, err := NewVerifiedPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour, verifierFromPEM(t, pub))
	if err != nil {
		t.Fatal(err)
	}
	// Tampered: payload swapped after signing.
	sb := es256(t, k, payloadFor("demo", "svc-x", 2, 200, []string{"read_file"}, nil))
	sb.Payload = base64.StdEncoding.EncodeToString(payloadFor("demo", "svc-x", 2, 200, []string{"read_file", "wire_transfer"}, nil))
	f.serveSigned(sb, nil)
	if err := c.Refresh(); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	// Unsigned (legacy) response.
	f.setBundle([]string{"wire_transfer"}, 3)
	if err := c.Refresh(); err == nil || !strings.Contains(err.Error(), errUnsignedBundle.Error()) {
		t.Fatalf("unsigned bundle: err=%v", err)
	}
	// Signed by a different key.
	other, _ := testKey(t)
	f.serveSigned(es256(t, other, payloadFor("demo", "svc-x", 4, 300, []string{"wire_transfer"}, nil)), nil)
	if err := c.Refresh(); err == nil {
		t.Fatal("foreign-key bundle accepted")
	}
	caps, v, ok := c.Get()
	if !ok || v != "1" || caps["wire_transfer"] {
		t.Fatalf("last good not kept: caps=%v v=%q ok=%v", caps, v, ok)
	}
}

func TestVerifiedCache_RefusesToStartOnUnsigned(t *testing.T) {
	_, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	f.setBundle([]string{"read_file"}, 1)
	if _, err := NewVerifiedPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour, verifierFromPEM(t, pub)); err == nil {
		t.Fatal("strict cache started on an unsigned bundle")
	}
}

func TestVerifyBundle_TenantAgentReplayAndRollback(t *testing.T) {
	k, pub := testKey(t)
	v := verifierFromPEM(t, pub)
	if _, err := verifyBundle(v, es256(t, k, payloadFor("evil", "svc-x", 1, 100, nil, nil)), "demo", "svc-x", 0); err == nil {
		t.Fatal("cross-tenant replay accepted")
	}
	if _, err := verifyBundle(v, es256(t, k, payloadFor("demo", "other", 1, 100, nil, nil)), "demo", "svc-x", 0); err == nil {
		t.Fatal("cross-agent replay accepted")
	}
	if _, err := verifyBundle(v, es256(t, k, payloadFor("demo", "svc-x", 1, 100, nil, nil)), "demo", "svc-x", 200); err == nil {
		t.Fatal("rollback accepted")
	}
	sb := es256(t, k, payloadFor("demo", "svc-x", 1, 100, nil, nil))
	sb.Alg = "HS256"
	if _, err := verifyBundle(v, sb, "demo", "svc-x", 0); err == nil {
		t.Fatal("alg confusion accepted")
	}
	if _, err := verifyBundle(v, nil, "demo", "svc-x", 0); !errors.Is(err, errUnsignedBundle) {
		t.Fatalf("nil bundle: %v", err)
	}
}

func TestVerifyBundle_KidPin(t *testing.T) {
	k, pub := testKey(t)
	v, err := loadPolicyVerifier(func(key, d string) string {
		switch key {
		case "XTROM_POLICY_VERIFY_KEY":
			return pub
		case "XTROM_POLICY_VERIFY_KID":
			return "kms-2"
		}
		return d
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBundle(v, es256(t, k, payloadFor("demo", "svc-x", 1, 1, nil, nil)), "demo", "svc-x", 0); err == nil {
		t.Fatal("unpinned kid accepted")
	}
}

func TestLoadPolicyVerifier_HMACOnlyInLocalDev(t *testing.T) {
	env := map[string]string{"XTROM_POLICY_HMAC_KEY": "k"}
	get := func(k, d string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return d
	}
	if _, err := loadPolicyVerifier(get); err == nil {
		t.Fatal("HMAC accepted outside local dev")
	}
	env["XTROM_LOCAL_DEV"] = "1"
	v, err := loadPolicyVerifier(get)
	if err != nil || v == nil || v.Alg() != "HS256" {
		t.Fatalf("v=%v err=%v", v, err)
	}
	// Matches the control plane's HmacSigner: HMAC(key, sha256(payload)).
	p := payloadFor("demo", "svc-x", 1, 1, nil, nil)
	d := sha256.Sum256(p)
	m := hmac.New(sha256.New, []byte("k"))
	m.Write(d[:])
	sb := &signedBundle{Payload: base64.StdEncoding.EncodeToString(p), Alg: "HS256", Kid: "dev-hmac",
		Sig: base64.StdEncoding.EncodeToString(m.Sum(nil))}
	if _, err := verifyBundle(v, sb, "demo", "svc-x", 0); err != nil {
		t.Fatalf("valid HMAC rejected: %v", err)
	}
	if none, err := loadPolicyVerifier(func(_, d string) string { return d }); none != nil || err != nil {
		t.Fatalf("no env → want (nil,nil), got %v %v", none, err)
	}
}

func TestDecideWith_SensitivityOverrides(t *testing.T) {
	untrusted := map[string]Arg{"q": {Trust: "UNTRUSTED", Value: "x"}}
	caps := map[string]bool{"my_tool": true, "read_file": true, "http_post": true}
	ov := sensLevels(map[string]string{"my_tool": "low", "read_file": "HIGH", "http_post": "LOW"})
	// Unknown custom tool defaults HIGH → untrusted blocked; overridden LOW → allowed.
	if d := decide(Req{Action: "my_tool", Args: untrusted}, caps, nil, "dev"); d.Verdict != "BLOCK" {
		t.Fatalf("default custom tool: %+v", d)
	}
	if d := decideWith(Req{Action: "my_tool", Args: untrusted}, caps, nil, "dev", ov); d.Verdict != "ALLOW" {
		t.Fatalf("LOW override: %+v", d)
	}
	// Raising read_file to HIGH gates untrusted input.
	if d := decideWith(Req{Action: "read_file", Args: untrusted}, caps, nil, "dev", ov); d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("HIGH override: %+v", d)
	}
	// Built-in sinks stay gated even when overridden LOW.
	if d := decideWith(Req{Action: "http_post", Args: untrusted}, caps, nil, "dev", ov); d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("sink overridden LOW: %+v", d)
	}
}

func TestUnsignedPolicyOnlyInExplicitLocalDev(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{}, false},
		{map[string]string{"XTROM_LOCAL_DEV": "0"}, false},
		{map[string]string{"XTROM_LOCAL_DEV": "1"}, true},
	} {
		get := func(k, d string) string {
			if v, ok := c.env[k]; ok {
				return v
			}
			return d
		}
		if got := unsignedPolicyAllowed(get); got != c.want {
			t.Fatalf("env=%v allowed=%v want %v", c.env, got, c.want)
		}
	}
}
