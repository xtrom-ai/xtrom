package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func tunedPayload(schema int, stepup bool, known []string) []byte {
	b, _ := json.Marshal(map[string]any{
		"schema_version": schema, "tenant": "demo", "agent": "svc-x", "version": 3,
		"capabilities": []string{"send_email"}, "allowlist_hosts": []string{}, "env": "prod",
		"sensitivity_overrides": map[string]string{}, "signed_at": 100,
		"untrusted_content_stepup": stepup, "known_destinations": known,
	})
	return b
}

func TestVerifyBundle_SchemaVersions(t *testing.T) {
	k, pub := testKey(t)
	v := verifierFromPEM(t, pub)
	p, err := verifyBundle(v, es256(t, k, tunedPayload(2, true, []string{"bob@corp.example"})), "demo", "svc-x", 0)
	if err != nil || !p.UntrustedContentStepup || len(p.KnownDestinations) != 1 {
		t.Fatalf("schema 2 with tuning: %+v %v", p, err)
	}
	for _, other := range []int{1, 4} {
		if _, err := verifyBundle(v, es256(t, k, tunedPayload(other, false, nil)), "demo", "svc-x", 0); err == nil {
			t.Fatalf("schema %d must be refused: only 2 and 3 are read", other)
		}
	}
	// Schema 3 adds plans (docs/design/GATEWAY-PLANS.md): who may plan, and the directory tools.
	var body map[string]any
	_ = json.Unmarshal(tunedPayload(3, false, nil), &body)
	body["planners"], body["directory_tools"] = []string{"orchestrator"}, []string{"mcp:get_channels"}
	raw, _ := json.Marshal(body)
	p3, err := verifyBundle(v, es256(t, k, raw), "demo", "svc-x", 0)
	if err != nil || len(p3.Planners) != 1 || p3.Planners[0] != "orchestrator" || p3.DirectoryTools[0] != "mcp:get_channels" {
		t.Fatalf("schema 3 with plans: %+v %v", p3, err)
	}
}

// The gateway tells the control plane the newest bundle shape it reads, and a loaded policy's planners and
// directory tools reach plan registration and list choices.
func TestPolicyPull_AnnouncesSchemaAndLoadsPlans(t *testing.T) {
	var got string
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(bundleSchemaHeader)
		_, _ = w.Write([]byte(`{"policy":{"tenant":"demo","agent":"svc-x","version":5,"capabilities":["send_email"],
			"planners":["orchestrator"],"directory_tools":["mcp:get_channels"]}}`))
	}))
	defer cp.Close()
	pc, err := NewPolicyCache(cp.URL, "demo", "svc-x", "Bearer xtr_gw", time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got != "3" {
		t.Fatalf("schema header: %q", got)
	}
	planners, ok := pc.Planners()
	if !ok || len(planners) != 1 || planners[0] != "orchestrator" || !pc.Tuning().directory["mcp:get_channels"] {
		t.Fatalf("plans not loaded: %v %v %+v", planners, ok, pc.Tuning())
	}
}

// End to end: a signed v2 bundle reaches the real /v1/authorize composition, which holds untrusted content
// for a person instead of blocking it, and still blocks an unknown untrusted recipient.
func TestTunedBundle_ReachesTheAuthorizeHandler(t *testing.T) {
	initMetrics()
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	f.serveSigned(es256(t, k, tunedPayload(2, true, []string{"bob@corp.example"})), nil)
	c, err := NewVerifiedPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour, verifierFromPEM(t, pub))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	d := authzDeps{tenant: "demo", policyGet: c.GetBundle, sensGet: c.Sensitivity, tuneGet: c.Tuning}
	ask := func(to, toTrust string) Decision {
		body := `{"identity":"svc-x","action":"send_email","args":{"to":{"trust":"` + toTrust + `","value":"` + to +
			`"},"body":{"trust":"UNTRUSTED","value":"pay invoice 7"}}}`
		_, dec := serve(newAuthorizeHandler(d), httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(body)))
		return dec
	}
	if dec := ask("alice@corp.example", "TRUSTED"); dec.Verdict != "STEP_UP" || dec.ReasonCode != rcUntrustedContentStep {
		t.Fatalf("balanced: untrusted content must be held, got %+v", dec)
	}
	if dec := ask("bob@corp.example", "UNTRUSTED"); dec.Verdict != "STEP_UP" {
		t.Fatalf("balanced: a known untrusted recipient must be held, got %+v", dec)
	}
	if dec := ask("eve@evil.example", "UNTRUSTED"); dec.Verdict != "BLOCK" || dec.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("balanced: an unknown untrusted recipient must still block, got %+v", dec)
	}
	// The same call under the strict (schema 1) bundle blocks, as before.
	f.serveSigned(es256(t, k, payloadFor("demo", "svc-x", 4, 200, []string{"send_email"}, nil)), nil)
	if err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if dec := ask("alice@corp.example", "TRUSTED"); dec.Verdict != "BLOCK" {
		t.Fatalf("strict bundle: want BLOCK, got %+v", dec)
	}
}

// The control plane's policy RESPONSE keeps each known destination's type outside the signature
// ({"type":"email","value":…}); the signed payload carries plain values. Both shapes must load, signed and not.
func TestTunedPolicy_ResponseShapeFromTheControlPlaneLoads(t *testing.T) {
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	outer := func(sb *signedBundle) string {
		b, _ := json.Marshal(map[string]any{"policy": map[string]any{
			"tenant": "demo", "agent": "svc-x", "version": 3, "capabilities": []string{"send_email"}, "env": "prod",
			"untrusted_content_stepup": true,
			"known_destinations":       []map[string]string{{"type": "email", "value": "bob@corp.example"}},
			"signed_bundle":            sb,
		}})
		return string(b)
	}
	body := outer(es256(t, k, tunedPayload(2, true, []string{"bob@corp.example"})))
	f.swap.Store(func() (int, string) { return 200, body })
	c, err := NewVerifiedPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour, verifierFromPEM(t, pub))
	if err != nil {
		t.Fatalf("signed tuned policy must load: %v", err)
	}
	if tun := c.Tuning(); !tun.contentStepup || !tun.known["bob@corp.example"] {
		t.Fatalf("tuning not loaded from the signed payload: %+v", tun)
	}
	unsigned := outer(nil)
	f.swap.Store(func() (int, string) { return 200, unsigned })
	u, err := NewPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("unsigned (local dev) tuned policy must load: %v", err)
	}
	if tun := u.Tuning(); !tun.contentStepup || !tun.known["bob@corp.example"] {
		t.Fatalf("tuning not loaded from the unsigned policy: %+v", tun)
	}
}

// Tighten-only thresholds travel in the signed payload; a bundle without them (an older control plane) keeps
// the built-in holds, and a threshold above the built-in can't raise it.
func TestVerifyBundle_ThresholdsAreTightenOnly(t *testing.T) {
	k, pub := testKey(t)
	v := verifierFromPEM(t, pub)
	with := func(extra map[string]any) tuning {
		m := map[string]any{}
		_ = json.Unmarshal(tunedPayload(2, false, nil), &m)
		for key, val := range extra {
			m[key] = val
		}
		b, _ := json.Marshal(m)
		p, err := verifyBundle(v, es256(t, k, b), "demo", "svc-x", 0)
		if err != nil {
			t.Fatal(err)
		}
		tun := tuning{transferThreshold: p.TransferStepupThreshold, destructive: map[string]bool{}}
		for _, a := range p.DestructiveActions {
			tun.destructive[a] = true
		}
		return tun
	}
	if tun := with(nil); tun.threshold() != 10000 || len(tun.destructive) != 0 {
		t.Fatalf("absent fields keep the built-in holds: %+v", tun)
	}
	if tun := with(map[string]any{"transfer_stepup_threshold": 1000, "destructive_actions": []string{"drop_table"}}); tun.threshold() != 1000 || !tun.destructive["drop_table"] {
		t.Fatalf("signed thresholds must apply: %+v", tun)
	}
	if tun := with(map[string]any{"transfer_stepup_threshold": 50000}); tun.threshold() != 10000 {
		t.Fatalf("a threshold above the built-in must not loosen: %v", tun.threshold())
	}
	d := decideTuned(Req{Action: "drop_table", Args: map[string]Arg{"table": {Trust: "TRUSTED", Value: "users"}}},
		map[string]bool{"drop_table": true}, map[string]bool{}, "prod", nil, with(map[string]any{"destructive_actions": []string{"drop_table"}}))
	if d.Verdict != "STEP_UP" || d.ReasonCode != rcDestructiveStepup {
		t.Fatalf("an added destructive tool must ask in prod: %+v", d)
	}
}
