package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// policyServer serves one unsigned policy per agent (local-dev shape) and counts pulls per agent.
func policyServer(t *testing.T, caps map[string]string, pulls map[string]*atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent := r.URL.Query().Get("agent")
		if n := pulls[agent]; n != nil {
			n.Add(1)
		}
		c, ok := caps[agent]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"policy":{"tenant":"demo","agent":"` + agent + `","version":1,"capabilities":["` + c + `"],"env":"prod"}}`))
	}))
}

func authedAs(agent, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/authorize", strings.NewReader(body))
	return r.WithContext(context.WithValue(r.Context(), inboundKey{}, agent))
}

func testAgents(cpURL string) *agentPolicies {
	a := newAgentPolicies(cpURL, "demo", "xtr_gw", 30*time.Second, 5*time.Minute, nil, "", 2)
	a.newPolicy = func(agent, _ string) (*PolicyCache, error) {
		return NewPolicyCache(cpURL, "demo", agent, a.auth, a.ttl, a.maxStale)
	}
	a.newAllowances = func(string) *AllowanceCache { return nil }
	return a
}

// An authenticated agent is decided under its own policy, never the gateway agent's.
func TestAuthenticatedAgentsAreDecidedUnderTheirOwnPolicy(t *testing.T) {
	initMetrics()
	cp := policyServer(t, map[string]string{"svc-gw": "read_file", "svc-b": "http_post"}, nil)
	defer cp.Close()
	gw, err := NewPolicyCache(cp.URL, "demo", "svc-gw", "Bearer xtr_gw", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	d := staticDeps()
	sc := scopeOf("svc-gw", gw, nil)
	d.policyGet, d.sensGet, d.tuneGet, d.policyOffline, d.agent = sc.policyGet, sc.sensGet, sc.tuneGet, sc.policyOffline, "svc-gw"
	d.agents = testAgents(cp.URL)
	h := newAuthorizeHandler(d)
	read := `{"action":"read_file","args":{"path":{"trust":"TRUSTED","value":"/tmp/x"}}}`
	post := `{"action":"http_post","args":{"url":{"trust":"TRUSTED","value":"https://api.github.com"}}}`

	if _, dec := serve(h, authedAs("svc-gw", read)); dec.Verdict != "ALLOW" || dec.Identity != "svc-gw" {
		t.Fatalf("the gateway's agent keeps its own policy: %+v", dec)
	}
	if _, dec := serve(h, authedAs("svc-b", read)); dec.Verdict != "BLOCK" || dec.Identity != "svc-b" {
		t.Fatalf("svc-b must not borrow the gateway agent's read_file: %+v", dec)
	}
	if _, dec := serve(h, authedAs("svc-b", post)); dec.Verdict == "BLOCK" && dec.Layer == "L4:scope" {
		t.Fatalf("svc-b's own capability applies: %+v", dec)
	}
	if _, dec := serve(h, authedAs("svc-gw", post)); dec.Layer != "L4:scope" {
		t.Fatalf("the gateway's agent must not gain svc-b's capability: %+v", dec)
	}
}

// No verified policy for an agent → its calls fail closed; a retry waits, other agents are unaffected.
func TestAnAgentWithoutPolicyFailsClosedAlone(t *testing.T) {
	initMetrics()
	pulls := map[string]*atomic.Int32{"svc-x": {}}
	cp := policyServer(t, map[string]string{"svc-b": "read_file"}, pulls)
	defer cp.Close()
	d := staticDeps()
	d.agent = "svc-gw"
	d.agents = testAgents(cp.URL)
	h := newAuthorizeHandler(d)
	read := `{"action":"read_file","args":{"path":{"trust":"TRUSTED","value":"/tmp/x"}}}`
	for i := 0; i < 3; i++ {
		if _, dec := serve(h, authedAs("svc-x", read)); dec.Verdict != "BLOCK" || dec.ReasonCode != rcFailClosed || dec.ID == "" {
			t.Fatalf("an agent without a verified policy fails closed: %+v", dec)
		}
	}
	if n := pulls["svc-x"].Load(); n != 1 {
		t.Fatalf("a failed agent is retried after a pause, not on every call: %d pulls", n)
	}
	if _, dec := serve(h, authedAs("svc-b", read)); dec.Verdict != "ALLOW" {
		t.Fatalf("other agents are unaffected: %+v", dec)
	}
}

// Bounded: past the limit the least recently used agent is dropped (and re-fetched if it comes back); idle
// agents are dropped after an hour.
func TestAgentCachesAreBoundedAndExpire(t *testing.T) {
	cp := policyServer(t, map[string]string{"a": "x", "b": "x", "c": "x"}, nil)
	defer cp.Close()
	a := testAgents(cp.URL) // max 2
	now := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return now }
	for _, ag := range []string{"a", "b", "c"} {
		if _, ok := a.scope(ag); !ok {
			t.Fatalf("scope %s", ag)
		}
		now = now.Add(time.Second)
	}
	if a.len() != 2 {
		t.Fatalf("want 2 cached agents, got %d", a.len())
	}
	now = now.Add(2 * time.Hour)
	a.scope("c")
	if a.len() != 1 {
		t.Fatalf("idle agents are dropped: %d", a.len())
	}
}

func TestAgentCacheFilesAreNamedByHash(t *testing.T) {
	a := newAgentPolicies("https://cp", "demo", "t", time.Second, time.Second, nil, "/var/lib/xtrom/policy", 0)
	f := a.cacheFile("../../etc/passwd")
	if !strings.HasPrefix(f, "/var/lib/xtrom/policy/") || strings.Contains(strings.TrimPrefix(f, "/var/lib/xtrom/policy/"), "/") {
		t.Fatalf("an agent name must never become a path: %s", f)
	}
}

// The same on MCP: a signed-in agent's tool calls are scoped by its own policy.
func TestMCPCallsAreDecidedUnderTheCallersPolicy(t *testing.T) {
	initMetrics()
	cp := policyServer(t, map[string]string{"svc-gw": "mcp:read_notes", "agent-b": "mcp:send_message"}, nil)
	defer cp.Close()
	gw, err := NewPolicyCache(cp.URL, "demo", "svc-gw", "Bearer xtr_gw", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	sc := scopeOf("svc-gw", gw, nil)
	px.policyGet, px.policyOffline, px.agent, px.agents = sc.policyGet, sc.policyOffline, "svc-gw", testAgents(cp.URL)
	callAs(t, px, "agent-b", "s1", listReq)
	approveListedTool(t, px, "send_message")
	read := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"NOTES.md"}}}`
	send := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_message","arguments":{"text":"weekly summary"}}}`
	if !isBlocked(callAs(t, px, "agent-b", "s1", read)) {
		t.Fatal("agent-b must not use the gateway agent's read_notes")
	}
	if isBlocked(callAs(t, px, "agent-b", "s1", send)) {
		t.Fatal("agent-b's own send_message applies")
	}
	if !isBlocked(callAs(t, px, "svc-gw", "s2", send)) {
		t.Fatal("the gateway agent must not gain agent-b's send_message")
	}
}
