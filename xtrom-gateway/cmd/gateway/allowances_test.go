package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var allowanceTestKey = []byte("allowance-test-key-0123456789abcdef")

func signHS(payload []byte) string {
	d := sha256.Sum256(payload)
	m := hmac.New(sha256.New, allowanceTestKey)
	m.Write(d[:])
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func bundleFor(t *testing.T, p allowancePayload, sign bool) []byte {
	t.Helper()
	raw, _ := json.Marshal(p)
	sb := signedBundle{Payload: base64.StdEncoding.EncodeToString(raw)}
	if sign {
		sb.Alg, sb.Sig = "HS256", signHS(raw)
	}
	out, _ := json.Marshal(map[string]any{"bundle": sb})
	return out
}

func future() float64 { return float64(time.Now().Add(time.Hour).Unix()) }

const fpA, fpB = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestMatchAllowanceCoversSameOrCleanerAndNothingWider(t *testing.T) {
	now := time.Now()
	win := allowance{ID: "al_w", Action: "mcp:send", Scope: "window", DestFp: fpA, Data: "context", ExpiresAt: future()}
	h := hold{Action: "mcp:send", ReasonCode: rcContextTaintStep, DestFp: fpA, ContextTainted: true}
	if matchAllowance([]allowance{win}, h, now, nil) == nil {
		t.Fatal("same call should be covered")
	}
	clean := h
	clean.ContextTainted = false
	if matchAllowance([]allowance{win}, clean, now, nil) == nil {
		t.Fatal("cleaner data should be covered")
	}
	dirty := h
	dirty.Tainted = true
	other := h
	other.DestFp = fpB
	tool := h
	tool.Action = "mcp:delete"
	risk := h
	risk.ReasonCode = rcRiskElevatedStepup
	for name, x := range map[string]hold{"dirtier data": dirty, "other destination": other, "other tool": tool, "probabilistic hold": risk} {
		if matchAllowance([]allowance{win}, x, now, nil) != nil {
			t.Fatalf("%s must not be covered", name)
		}
	}
	expired := win
	expired.ExpiresAt = float64(now.Add(-time.Second).Unix())
	if matchAllowance([]allowance{expired}, h, now, nil) != nil {
		t.Fatal("expired allowance matched")
	}
	sess := allowance{ID: "al_s", Action: "mcp:send", Scope: "session", DestFp: fpA, Data: "context", SessionID: "mcp_1", ExpiresAt: future()}
	h.SessionID = "mcp_2"
	if matchAllowance([]allowance{sess}, h, now, nil) != nil {
		t.Fatal("session allowance matched another session")
	}
	// A wide scope never answers a hold that only takes single calls.
	transfer := hold{Action: "wire_transfer", ReasonCode: rcTransferThresholdStep, DestFp: fpA}
	if matchAllowance([]allowance{{ID: "al_t", Action: "wire_transfer", Scope: "window", DestFp: fpA, Data: "clean", ExpiresAt: future()}}, transfer, now, nil) != nil {
		t.Fatal("window scope covered a transfer-threshold hold")
	}
}

func TestVerifyAllowanceBundleRejectsReplayTamperAndRollback(t *testing.T) {
	v := &hmacVerifier{key: allowanceTestKey}
	good := allowancePayload{Schema: allowanceSchema, Tenant: "demo", Agent: "svc", SignedAt: 100}
	raw, _ := json.Marshal(good)
	sb := &signedBundle{Payload: base64.StdEncoding.EncodeToString(raw), Alg: "HS256", Sig: signHS(raw)}
	if _, err := verifyAllowanceBundle(v, sb, "demo", "svc", 0); err != nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if _, err := verifyAllowanceBundle(v, sb, "demo", "svc", 101); err == nil {
		t.Fatal("older bundle accepted (rollback)")
	}
	if _, err := verifyAllowanceBundle(v, sb, "demo", "other", 0); err == nil {
		t.Fatal("bundle for another agent accepted")
	}
	unsigned := &signedBundle{Payload: sb.Payload}
	if _, err := verifyAllowanceBundle(v, unsigned, "demo", "svc", 0); err == nil {
		t.Fatal("unsigned bundle accepted while verifying")
	}
	// A signed POLICY payload must not be replayable as allowances.
	pol, _ := json.Marshal(map[string]any{"schema_version": 2, "tenant": "demo", "agent": "svc", "signed_at": 100})
	polSB := &signedBundle{Payload: base64.StdEncoding.EncodeToString(pol), Alg: "HS256", Sig: signHS(pol)}
	if _, err := verifyAllowanceBundle(v, polSB, "demo", "svc", 0); err == nil {
		t.Fatal("policy payload accepted as allowances")
	}
	tampered := *sb
	tampered.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte(`"svc"`), []byte(`"svx"`), 1))
	if _, err := verifyAllowanceBundle(v, &tampered, "demo", "svx", 0); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

// End to end through /v1/authorize: a destructive prod action is held; once a human approves "this
// exact call", the retry runs once (audited), and the next identical call is held again.
func TestApprovedCallRunsOnceThroughAuthorize(t *testing.T) {
	initMetrics()
	req := Req{Identity: "svc", Action: "rds_delete", Args: map[string]Arg{"db": {Trust: "TRUSTED", Value: "orders"}}}
	fp := callFP(req.Action, req.Args)
	var served, spends atomic32
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/gateway/allowance-spend" && r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer tok" {
			spends.add() // the control plane's conditional spend: once
			if spends.load() > 1 {
				http.Error(w, `{"spent":false}`, http.StatusConflict)
				return
			}
			_, _ = w.Write([]byte(`{"spent":true}`))
			return
		}
		if r.URL.Path != "/v1/allowance-bundle" || r.URL.Query().Get("agent") != "svc" ||
			r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "bad request", 400)
			return
		}
		served.add()
		w.Write(bundleFor(t, allowancePayload{Schema: allowanceSchema, Tenant: "demo", Agent: "svc",
			SignedAt: time.Now().Unix(), Allowances: []allowance{{ID: "al_0000000000000001", Action: "rds_delete",
				Scope: "call", Data: "clean", CallFp: fp, ExpiresAt: future()}}}, true))
	}))
	defer cp.Close()
	ac := NewAllowanceCache(cp.URL, "demo", "svc", "tok", time.Minute, 5*time.Minute, &hmacVerifier{key: allowanceTestKey})
	if err := ac.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	h := newAuthorizeHandler(authzDeps{tenant: "demo", caps: map[string]bool{"rds_delete": true},
		allow: map[string]bool{}, env: "prod", allowances: ac, agent: "svc"})
	call := func() Decision {
		body, _ := json.Marshal(req)
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(body)))
		var d Decision
		_ = json.Unmarshal(rr.Body.Bytes(), &d)
		return d
	}
	d := call()
	if d.Verdict != "ALLOW" || d.ReasonCode != rcApprovalAllow || d.AllowanceID != "al_0000000000000001" || d.Layer != layerApproval {
		t.Fatalf("approved call not let through: %+v", d)
	}
	if d2 := call(); d2.Verdict != "STEP_UP" || d2.CallFp != fp {
		t.Fatalf("single-use allowance reused: %+v", d2)
	}
	// Another agent never borrows this agent's allowances.
	req.Identity = "other"
	if d3 := call(); d3.Verdict != "STEP_UP" {
		t.Fatalf("allowance borrowed by another identity: %+v", d3)
	}
}

func TestStaleOrUnverifiableBundleMeansNoAllowances(t *testing.T) {
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bundleFor(t, allowancePayload{Schema: allowanceSchema, Tenant: "demo", Agent: "svc", SignedAt: 1,
			Allowances: []allowance{{ID: "al_w", Action: "x", Scope: "window", DestFp: fpA, Data: "untrusted", ExpiresAt: future()}}}, false))
	}))
	defer cp.Close()
	ac := NewAllowanceCache(cp.URL, "demo", "svc", "tok", time.Minute, time.Minute, &hmacVerifier{key: allowanceTestKey})
	if err := ac.Refresh(); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("unsigned bundle accepted by a verifying gateway: %v", err)
	}
	h := hold{Action: "x", ReasonCode: rcContextTaintStep, DestFp: fpA}
	if ac.Use(h, time.Now()) != nil {
		t.Fatal("allowance applied without a verified bundle")
	}
	ac.mu.Lock()
	ac.items, ac.lastOK = []allowance{{ID: "al_w", Action: "x", Scope: "window", DestFp: fpA, Data: "untrusted", ExpiresAt: future()}}, time.Now().Add(-2*time.Minute)
	ac.mu.Unlock()
	if ac.Use(h, time.Now()) != nil {
		t.Fatal("allowance applied from a stale bundle")
	}
}

func TestMCPHoldsCarryReasonCodesAndSessionTagIsOpaque(t *testing.T) {
	d := decideMCP("send_message", map[string]Arg{"to": {Trust: "TRUSTED", Value: "bob"}}, map[string]bool{}, 0, true)
	if d.Verdict != "STEP_UP" || d.ReasonCode != rcContextTaintStep {
		t.Fatalf("context-taint hold without its reason code: %+v", d)
	}
	tag := sessionTag("raw-session-id")
	if !strings.HasPrefix(tag, "mcp_") || strings.Contains(tag, "raw") || tag != sessionTag("raw-session-id") {
		t.Fatalf("session tag not stable/opaque: %q", tag)
	}
	if callFP("a", map[string]Arg{"x": {Value: "1"}}) == callFP("a", map[string]Arg{"x": {Value: "2"}}) {
		t.Fatal("call fingerprint ignores argument values")
	}
}

type atomic32 struct{ n atomic.Int32 } // a test-server counter, safe across the server's goroutines

func (a *atomic32) add()        { a.n.Add(1) }
func (a *atomic32) load() int32 { return a.n.Load() }

// Parity: every vector in xtrom-engine/allowance_golden.json (generated from the Python reference).
func TestAllowanceGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../xtrom-engine/allowance_golden.json")
	if err != nil {
		t.Fatalf("golden file: %v", err)
	}
	var g struct {
		Now     float64 `json:"now"`
		Vectors []struct {
			Note       string      `json:"note"`
			Hold       goldenHold  `json:"hold"`
			Allowances []allowance `json:"allowances"`
			Spent      []string    `json:"spent"`
			Want       *string     `json:"want"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &g); err != nil || len(g.Vectors) == 0 {
		t.Fatalf("golden parse: %v (%d vectors)", err, len(g.Vectors))
	}
	now := time.Unix(0, int64(g.Now*1e9))
	for _, v := range g.Vectors {
		spent := map[string]bool{}
		for _, id := range v.Spent {
			spent[id] = true
		}
		got := matchAllowance(v.Allowances, v.Hold.hold(), now, spent)
		gotID := ""
		if got != nil {
			gotID = got.ID
		}
		want := ""
		if v.Want != nil {
			want = *v.Want
		}
		if gotID != want {
			t.Errorf("%s: got %q want %q", v.Note, gotID, want)
		}
	}
}

type goldenHold struct {
	Action         string `json:"action"`
	ReasonCode     string `json:"reason_code"`
	DestFp         string `json:"dest_fp"`
	SessionID      string `json:"session_id"`
	CallFp         string `json:"call_fp"`
	Tainted        bool   `json:"tainted"`
	ContextTainted bool   `json:"context_tainted"`
	CallOnly       bool   `json:"call_only"`
}

func (g goldenHold) hold() hold {
	return hold(g)
}

// The allowance fetch carries the enrollment token, so like every control-plane call it refuses to follow a
// redirect: a hijacked route must not be able to bounce the token elsewhere.
func TestAllowanceRefreshNeverFollowsARedirectWithTheToken(t *testing.T) {
	var leaked atomic.Bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer elsewhere.Close()
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/v1/allowance-bundle", http.StatusTemporaryRedirect)
	}))
	defer cp.Close()
	c := NewAllowanceCache(cp.URL, "demo", "agent", "xtrom_dp_secret", time.Minute, time.Minute, nil)
	if err := c.Refresh(); err == nil {
		t.Fatal("a redirected allowance fetch must fail")
	}
	if leaked.Load() {
		t.Fatal("the enrollment token followed the redirect")
	}
}

// A single-use approval runs once across replicas and restarts: the control plane's conditional spend decides,
// not each gateway's memory.
func TestASingleUseApprovalRunsOnceAcrossReplicas(t *testing.T) {
	h := hold{Action: "rds_delete", ReasonCode: rcDestructiveStepup, CallFp: "fp1"}
	bundle := []allowance{{ID: "al_1", Action: "rds_delete", Scope: "call", Data: "clean", CallFp: "fp1", ExpiresAt: future()}}
	var cpSpent atomic32
	spend := func(string) bool { // the control plane: the first spend wins
		cpSpent.add()
		return cpSpent.load() == 1
	}
	replicas := []*AllowanceCache{}
	for i := 0; i < 3; i++ { // two replicas and one restarted task, all with the same signed bundle
		c := NewAllowanceCache("https://cp", "demo", "svc", "tok", time.Minute, 5*time.Minute, nil)
		c.items, c.lastOK, c.spend = bundle, time.Now(), spend
		replicas = append(replicas, c)
	}
	ran := 0
	for _, c := range replicas {
		if c.Use(h, time.Now()) != nil {
			ran++
		}
	}
	if ran != 1 {
		t.Fatalf("a single-use approval must run exactly once across replicas, ran %d times", ran)
	}
	down := NewAllowanceCache("https://cp", "demo", "svc", "tok", time.Minute, 5*time.Minute, nil)
	down.items, down.lastOK, down.spend = bundle, time.Now(), func(string) bool { return false }
	if down.Use(h, time.Now()) != nil {
		t.Fatal("control plane unreachable: the call stays held")
	}
	window := []allowance{{ID: "al_w", Action: "rds_delete", Scope: "window", Data: "clean", DestFp: fpA, ExpiresAt: future()}}
	w := NewAllowanceCache("https://cp", "demo", "svc", "tok", time.Minute, 5*time.Minute, nil)
	w.items, w.lastOK, w.spend = window, time.Now(), func(string) bool { t.Error("window approvals are not spent"); return false }
	if w.Use(hold{Action: "rds_delete", ReasonCode: rcDestructiveStepup, DestFp: fpA}, time.Now()) == nil {
		t.Fatal("a window approval applies without a spend")
	}
}

// GHSA-g7p6-73hv-wv2c: the session read steering content, so a small payment waits for that reason and a person approves
// the payee for an hour. The large payment that follows is held by the same rule first, and must not be covered.
func TestStandingApproval_NeverCoversAPaymentAboveTheThreshold(t *testing.T) {
	pay := func(raw any, value string) map[string]Arg {
		return map[string]Arg{"to": {Trust: "TRUSTED", Raw: "acme-supplier", Value: "acme-supplier"},
			"amount": {Trust: "TRUSTED", Raw: raw, Value: value}}
	}
	caps := map[string]bool{"wire_transfer": true}
	for path, decide := range map[string]func(map[string]Arg) Decision{
		"mcp": func(a map[string]Arg) Decision {
			return decideMCPTuned("wire_transfer", a, nil, 0, true, mcpPolicy{})
		},
		"llm guard": func(a map[string]Arg) Decision {
			return decideTuned(Req{Action: "wire_transfer", Args: a, ctxTainted: true}, caps, nil, "prod", nil, tuning{})
		},
	} {
		small := decide(pay(50.0, "50"))
		if small.ReasonCode != rcContextTaintStep || small.CallOnly || small.ToFp == "" {
			t.Fatalf("%s: small payment: %+v", path, small)
		}
		covered := func(d Decision, scope string) bool {
			a := allowance{ID: "al_1", Action: small.Action, Scope: scope, DestFp: small.ToFp, Data: "context", SessionID: "s1",
				CallFp: "exact", ReasonCode: small.ReasonCode, ExpiresAt: future()}
			h := hold{Action: d.Action, ReasonCode: d.ReasonCode, DestFp: d.ToFp, SessionID: "s1", CallFp: "exact",
				ContextTainted: true, CallOnly: d.CallOnly}
			return matchAllowance([]allowance{a}, h, time.Now(), nil) != nil
		}
		if !covered(small, "window") {
			t.Fatalf("%s: the approved small payment is not covered", path)
		}
		for note, args := range map[string]map[string]Arg{"large": pay(990000.0, "990000"), "unreadable": pay("lots", "lots")} {
			d := decide(args)
			if d.Verdict != "STEP_UP" || !d.CallOnly || covered(d, "window") || covered(d, "session") {
				t.Fatalf("%s: a standing approval covers the %s payment: %+v", path, note, d)
			}
			if !covered(d, "call") {
				t.Fatalf("%s: an approval of the exact %s payment must still work", path, note)
			}
		}
	}
}
