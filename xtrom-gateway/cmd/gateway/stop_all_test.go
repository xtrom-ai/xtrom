package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Stop all agents (docs/design/STOP-ALL-AGENTS.md): a signed stop reaches every path a call can take, outranks the
// kill switch, monitor mode and approvals, and only a newer signed directive releases it.

// stopDirectives serves signed directives; `extra` is merged into the payload.
func stopDirectives(t *testing.T) (srv *httptest.Server, serve func(signedAt int64, extra map[string]any), v policyVerifier) {
	t.Helper()
	k, pemText := testKey(t)
	v = verifierFromPEM(t, pemText)
	var body atomic.Value
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body.Load().([]byte))
	}))
	t.Cleanup(srv.Close)
	serve = func(signedAt int64, extra map[string]any) {
		p := map[string]any{"schema": directiveSchema, "tenant": "demo", "enforcement_enabled": true,
			"enforcement_kill_expires_at": nil, "workspace_mode": map[string]any{"mode": "enforce", "expires_at": nil},
			"signed_at": signedAt}
		for key, val := range extra {
			p[key] = val
		}
		raw, _ := json.Marshal(p)
		b, _ := json.Marshal(map[string]any{"tenant": "demo", "directive": es256(t, k, raw)})
		body.Store(b)
	}
	return srv, serve, v
}

func TestAStopOutranksTheKillSwitchAndMonitorAndOnlyANewerDirectiveReleasesIt(t *testing.T) {
	srv, serve, v := stopDirectives(t)
	now := time.Now().Unix()
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	loose := map[string]any{"enforcement_enabled": false, "enforcement_kill_expires_at": later,
		"workspace_mode": map[string]any{"mode": "monitor", "expires_at": later}}
	serve(now, loose)
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	if c.Enabled() || !c.Monitor() || c.Stopped() || c.Held("svc-a") != "" {
		t.Fatal("setup: the kill switch and monitor are on, nothing is stopped")
	}
	loose["stop_all"] = true
	serve(now+1, loose)
	_ = c.Refresh()
	if !c.Stopped() || !c.Enabled() || c.Monitor() || c.Held("svc-a") != heldStopped || c.Held("") != heldStopped {
		t.Fatalf("stopped=%v enabled=%v monitor=%v held=%q", c.Stopped(), c.Enabled(), c.Monitor(), c.Held("svc-a"))
	}
	delete(loose, "stop_all")
	serve(now, loose) // captured before the stop
	_ = c.Refresh()
	if !c.Stopped() {
		t.Fatal("a replayed older directive must not release the stop")
	}
	srv.Close() // the control plane is gone, and the cached settings go stale
	_ = c.Refresh()
	c.mu.Lock()
	c.lastRefreshOK = time.Now().Add(-24 * time.Hour)
	c.mu.Unlock()
	if !c.Stopped() || c.Held("svc-a") != heldStopped {
		t.Fatal("losing the control plane must not release the stop")
	}
}

func TestAStopIsReleasedByANewerDirectiveAndSurvivesARestart(t *testing.T) {
	srv, serve, v := stopDirectives(t)
	now := time.Now().Unix()
	serve(now, map[string]any{"stop_all": true})
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	c.signinFile = filepath.Join(t.TempDir(), "directive.json")
	_ = c.Refresh()
	restarted := &SettingsCache{verifier: v, tenant: "demo", signinFile: c.signinFile}
	if err := restarted.loadSigninFile(); err != nil || restarted.Held("svc-a") != heldStopped {
		t.Fatalf("a restart during an outage must stay stopped: %v", err)
	}
	serve(now+5, nil)
	_ = c.Refresh()
	if c.Stopped() || c.Held("svc-a") != "" {
		t.Fatal("a newer signed directive releases it")
	}
}

func TestAnUnsignedOrForeignStopIsIgnored(t *testing.T) {
	srv, serve, v := stopDirectives(t)
	serve(time.Now().Unix(), map[string]any{"stop_all": true, "tenant": "someone-else"})
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	if c.Stopped() {
		t.Fatal("another workspace's stop must not stop this one")
	}
}

func allStopped(string) string { return heldStopped }

func TestAStoppedWorkspaceRefusesEveryAuthorizeCall(t *testing.T) {
	initMetrics()
	for _, monitor := range []bool{false, true} {
		d := staticDeps()
		d.held, d.monitor = allStopped, func() bool { return monitor }
		_, dec := serve(newAuthorizeHandler(d), allowProbe())
		if dec.Verdict != "BLOCK" || dec.ReasonCode != rcWorkspaceStopped || dec.Layer != layerStopped || dec.Mode == "monitor" {
			t.Fatalf("monitor=%v: %+v", monitor, dec)
		}
	}
}

// Wired as main() wires it: the kill switch's answer comes from the same cache, so a stop ends it.
func TestAStopEndsAKillSwitchOnTheAuthorizePath(t *testing.T) {
	initMetrics()
	srv, serveDir, v := stopDirectives(t)
	off := map[string]any{"enforcement_enabled": false,
		"enforcement_kill_expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	serveDir(time.Now().Unix(), off)
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	d := staticDeps()
	d.enforcementEnabled, d.monitor, d.held = c.Enabled, c.Monitor, c.Held
	h := newAuthorizeHandler(d)
	if _, dec := serve(h, allowProbe()); dec.ReasonCode != "enforcement.disabled" {
		t.Fatalf("setup: %+v", dec)
	}
	off["stop_all"] = true
	serveDir(time.Now().Unix()+1, off)
	_ = c.Refresh()
	if _, dec := serve(h, allowProbe()); dec.Verdict != "BLOCK" || dec.ReasonCode != rcWorkspaceStopped {
		t.Fatalf("a stop outranks the kill switch: %+v", dec)
	}
}

func TestAStopReachesMCPToolCallsAndReadsButNotTheSession(t *testing.T) {
	initMetrics()
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	var stopped atomic.Bool
	px.held = func(string) string {
		if stopped.Load() {
			return heldStopped
		}
		return ""
	}
	callAs(t, px, "agent-ok", "s0", listReq)
	approveListedTool(t, px, "send_message")
	stopped.Store(true)
	before := calls.Load()
	if !isBlocked(callAs(t, px, "agent-ok", "s1", sendOK)) || !isBlocked(callAs(t, px, "", "s1", sendOK)) {
		t.Fatal("tool calls are refused, whoever calls")
	}
	for _, method := range []string{"resources/read", "prompts/get", "completion/complete", "made/up"} {
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":{}}`)))
		if !strings.Contains(rec.Body.String(), reasonWorkspaceStopped) {
			t.Fatalf("%s: %s", method, rec.Body.String())
		}
	}
	if calls.Load() != before {
		t.Fatalf("nothing reaches the server: %d", calls.Load()-before)
	}
	for _, method := range []string{"initialize", "ping", "notifications/initialized"} {
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"`+method+`"}`)))
		if strings.Contains(rec.Body.String(), "Blocked by Xtrom") {
			t.Fatalf("%s keeps the session open, so agents recover on release: %s", method, rec.Body.String())
		}
	}
	stopped.Store(false)
	if isBlocked(callAs(t, px, "agent-ok", "s1", sendOK)) {
		t.Fatal("released")
	}
}

func TestAStopReachesTheLLMGuards(t *testing.T) {
	g, cs := newTestGuard(t)
	g.d.held = allStopped
	g.agents.Paths = []string{"svc-support"}
	if _, out := guardPost(t, liteLLMGuard(g), guardBody("request", "c1", "support-key", nil)); out.Action != "BLOCKED" || !strings.Contains(out.BlockedReason, reasonWorkspaceStopped) {
		t.Fatalf("LiteLLM prompt: %+v", out)
	}
	read := toolCall("call_1", "read_inbox", map[string]any{})
	if _, out := guardPost(t, liteLLMGuard(g), guardBody("response", "c1", "support-key", map[string]any{"tool_calls": []any{read}})); out.Action != "BLOCKED" {
		t.Fatalf("LiteLLM tool call: %+v", out)
	}
	for _, kind := range []string{"chatComplete", "complete", "embed"} {
		if _, out := portkeyPost(t, portkeyGuard(g), "svc-support", map[string]any{"eventType": "beforeRequestHook", "requestType": kind,
			"request": map[string]any{"json": map[string]any{}}}); out.Verdict {
			t.Fatalf("Portkey %s prompt passed", kind)
		}
	}
	if _, out := portkeyPost(t, portkeyGuard(g), "svc-support", portkeyAfter(poisonedConversation(), []any{read}, false)); out.Verdict {
		t.Fatal("Portkey tool call passed")
	}
	for _, d := range cs.all() {
		if d.Verdict != "BLOCK" || d.ReasonCode != rcWorkspaceStopped || d.Layer != layerStopped {
			t.Fatalf("every refusal is recorded as the stop: %+v", d)
		}
	}
}

func TestAStopClosesTheEgressProxyExceptToTheControlPlane(t *testing.T) {
	initMetrics()
	cs := swapSink(t)
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer up.Close()
	p := newEgress(map[string]bool{authority(up.URL): true}, false)
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/", "", nil); isHTTPBlocked(rec) || hits.Load() != 1 {
		t.Fatalf("setup: allowed before the stop: %d", rec.Code)
	}
	p.stopped = func() bool { return true }
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/", "", nil); !isHTTPBlocked(rec) || hits.Load() != 1 {
		t.Fatalf("an allowlisted request is refused: %d", rec.Code)
	}
	if d := lastAudit(t, cs); d.ReasonCode != rcWorkspaceStopped {
		t.Fatalf("%+v", d)
	}
	connect := httptest.NewRequest(http.MethodConnect, "http://api.example.com:443", nil)
	connect.Host = "api.example.com:443"
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, connect)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a tunnel is refused: %d", rec.Code)
	}
	p.controlPlane = authority(up.URL)
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/", "", nil); isHTTPBlocked(rec) || hits.Load() != 2 {
		t.Fatalf("the control plane stays reachable, so a release is heard: %d", rec.Code)
	}
	p.controlPlane = "api.xtrom.example"
	for target, want := range map[string]bool{"api.xtrom.example:443": true, "API.xtrom.example": true,
		"api.xtrom.example:8443": false, "api.xtrom.example.evil.test:443": false, "": false} {
		if got := p.toControlPlane(target, "443"); got != want {
			t.Errorf("%q: %v", target, got)
		}
	}
}

func TestAStopRefusesCredentials(t *testing.T) {
	b, _, _, _ := testBroker(t)
	b.held = allStopped
	if rec, out := askAs(t, b, "svc-a", `{"role":"reader"}`); rec.Code != http.StatusForbidden || out["error"] != "jit.agent_held" {
		t.Fatalf("%d %v", rec.Code, out)
	}
}

func TestAgentCore_AStopRefusesAReplayedAnswerAndLeavesNoTrace(t *testing.T) {
	initMetrics()
	px := NewMCPProxy("", map[string]bool{})
	var stopped atomic.Bool
	px.held = func(string) string {
		if stopped.Load() {
			return heldStopped
		}
		return ""
	}
	h := agentcoreHook(px, nil, "")
	hook(t, h, acResponse("s1", "", listReq, acTools))
	req := acRequest("s1", "", acRead)
	if o, raw := hook(t, h, req); refused(o) {
		t.Fatalf("setup: %s", raw)
	}
	stopped.Store(true)
	if o, raw := hook(t, h, req); !refused(o) {
		t.Fatalf("the allowed answer from before the stop must not be replayed: %s", raw)
	}
	read := acRequest("s1", "", `{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"x"}}`)
	if _, raw := hook(t, h, read); !strings.Contains(raw, reasonWorkspaceStopped) {
		t.Fatalf("reads are refused: %s", raw)
	}
	stopped.Store(false)
	if o, raw := hook(t, h, req); refused(o) {
		t.Fatalf("a retry after the release runs: %s", raw)
	}
}
