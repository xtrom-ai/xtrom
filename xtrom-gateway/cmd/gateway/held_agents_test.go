package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Containment that stops the agent (design/CONTAINMENT-ENFORCEMENT.md).

// heldDirectives serves signed directives carrying held agents.
func heldDirectives(t *testing.T) (srv *httptest.Server, serve func(held []map[string]any, signedAt int64), v policyVerifier) {
	t.Helper()
	k, pemText := testKey(t)
	v = verifierFromPEM(t, pemText)
	var body atomic.Value
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body.Load().([]byte))
	}))
	serve = func(held []map[string]any, signedAt int64) {
		p := map[string]any{"schema": directiveSchema, "tenant": "demo", "enforcement_enabled": true,
			"enforcement_kill_expires_at": nil, "workspace_mode": map[string]any{"mode": "enforce", "expires_at": nil},
			"signed_at": signedAt}
		if held != nil {
			p["held_agents"] = held
		}
		raw, _ := json.Marshal(p)
		b, _ := json.Marshal(map[string]any{"tenant": "demo", "settings": map[string]any{"enforcement_enabled": true},
			"directive": es256(t, k, raw)})
		body.Store(b)
	}
	return srv, serve, v
}

func TestHeldAgentsComeOnlyFromAcceptedDirectivesAndAReplayCantReleaseThem(t *testing.T) {
	srv, serve, v := heldDirectives(t)
	defer srv.Close()
	now := time.Now().Unix()
	serve([]map[string]any{{"agent": "svc-a", "mode": "block"},
		{"agent": "svc-b", "mode": "hold", "until": now + 3600}, {"agent": "svc-c", "mode": "hold", "until": now - 1}}, now)
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	if c.Held("svc-a") != "block" || c.Held("svc-b") != "hold" || c.Held("svc-c") != "" || c.Held("svc-x") != "" {
		t.Fatalf("held: a=%q b=%q c=%q x=%q", c.Held("svc-a"), c.Held("svc-b"), c.Held("svc-c"), c.Held("svc-x"))
	}
	serve(nil, now-10) // an older directive, from before the quarantine
	_ = c.Refresh()
	if c.Held("svc-a") != "block" {
		t.Fatal("a replayed older directive must not release a quarantine")
	}
	serve(nil, now+10) // released by a newer signed directive
	_ = c.Refresh()
	if c.Held("svc-a") != "" {
		t.Fatal("a newer signed directive releases it")
	}
}

func TestAQuarantineSurvivesARestart(t *testing.T) {
	srv, serve, v := heldDirectives(t)
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "directive.json")
	now := time.Now().Unix()
	serve([]map[string]any{{"agent": "svc-a", "mode": "block"}}, now)
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	c.signinFile = file
	_ = c.Refresh()
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("directive not kept: %v", err)
	}
	restarted := &SettingsCache{verifier: v, tenant: "demo", signinFile: file}
	if err := restarted.loadSigninFile(); err != nil || restarted.Held("svc-a") != "block" {
		t.Fatalf("a restart during an outage must keep the quarantine: %v", err)
	}
}

func heldDeps(mode string, monitor bool) authzDeps {
	d := staticDeps()
	d.held = func(agent string) string {
		if agent == "svc-x" {
			return mode
		}
		return ""
	}
	d.monitor = func() bool { return monitor }
	return d
}

func TestAQuarantinedAgentIsRefusedEvenInMonitor(t *testing.T) {
	initMetrics()
	for _, monitor := range []bool{false, true} {
		h := newAuthorizeHandler(heldDeps("block", monitor))
		_, dec := serve(h, allowProbe())
		if dec.Verdict != "BLOCK" || dec.ReasonCode != rcAgentQuarantined || dec.Layer != layerQuarantine || dec.ID == "" {
			t.Fatalf("monitor=%v: a quarantined agent's call must be refused: %+v", monitor, dec)
		}
	}
	d := heldDeps("block", false)
	d.enforcementEnabled = func() bool { return false } // break-glass outranks it, audited as such
	if _, dec := serve(newAuthorizeHandler(d), allowProbe()); dec.Verdict != "ALLOW" || dec.ReasonCode != "enforcement.disabled" {
		t.Fatalf("the kill switch still takes Xtrom out of the path: %+v", dec)
	}
	other := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(
		`{"identity":"svc-y","action":"read_file","args":{"path":{"trust":"TRUSTED","value":"/tmp/x"}}}`))
	if _, dec := serve(newAuthorizeHandler(heldDeps("block", false)), other); dec.Verdict != "ALLOW" {
		t.Fatalf("other agents are unaffected: %+v", dec)
	}
}

func TestAHeldAgentWaitsForAPersonCallByCall(t *testing.T) {
	initMetrics()
	for _, monitor := range []bool{false, true} {
		_, dec := serve(newAuthorizeHandler(heldDeps("hold", monitor)), allowProbe())
		if dec.Verdict != "STEP_UP" || dec.ReasonCode != rcAgentHeld || dec.Mode == "monitor" {
			t.Fatalf("monitor=%v: a held agent's call waits for a person: %+v", monitor, dec)
		}
	}
	if _, dec := serve(newAuthorizeHandler(heldDeps("hold", false)), blockProbe()); dec.Verdict != "BLOCK" {
		t.Fatalf("a hold never loosens a block: %+v", dec)
	}
	h := hold{Action: "read_file", ReasonCode: rcAgentHeld, CallFp: "fp"}
	one := 1
	if matchAllowance([]allowance{{ID: "al_1", Action: "read_file", Scope: "call", Data: "clean", CallFp: "fp",
		ExpiresAt: float64(time.Now().Add(time.Hour).Unix()), UsesLeft: &one}}, h, time.Now(), map[string]bool{}) == nil {
		t.Fatal("approving the exact held call lets that one call through")
	}
	if matchAllowance([]allowance{{ID: "al_2", Action: "read_file", Scope: "window", Data: "untrusted", DestFp: "d",
		ExpiresAt: float64(time.Now().Add(time.Hour).Unix())}}, hold{Action: "read_file", ReasonCode: rcAgentHeld, DestFp: "d"},
		time.Now(), map[string]bool{}) != nil {
		t.Fatal("a standing approval must not lift a SOC hold")
	}
}

func TestMCPCallsOfAQuarantinedAgentAreRefused(t *testing.T) {
	initMetrics()
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	px.held = func(agent string) string {
		if agent == "agent-q" {
			return "block"
		}
		return ""
	}
	callAs(t, px, "agent-q", "s0", listReq)
	approveListedTool(t, px, "send_message")
	before := calls.Load()
	if !isBlocked(callAs(t, px, "agent-q", "s1", sendOK)) || calls.Load() != before {
		t.Fatal("a quarantined agent's MCP call is refused before the server")
	}
	if isBlocked(callAs(t, px, "agent-ok", "s1", sendOK)) {
		t.Fatal("other agents are unaffected")
	}
}

func TestACloudMetadataDestinationIsRefusedEvenInMonitor(t *testing.T) {
	initMetrics()
	meta := func() *http.Request {
		return httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(
			`{"identity":"svc-x","action":"http_post","args":{"url":{"trust":"TRUSTED","value":"http://169.254.169.254/latest/meta-data/"}}}`))
	}
	for _, monitor := range []bool{false, true} {
		d := staticDeps()
		d.monitor = func() bool { return monitor }
		_, dec := serve(newAuthorizeHandler(d), meta())
		if dec.Verdict != "BLOCK" || dec.ReasonCode != rcCloudMetadataDeny || dec.Mode == "monitor" {
			t.Fatalf("monitor=%v: a cloud metadata destination is refused: %+v", monitor, dec)
		}
	}
	d := staticDeps()
	d.monitor = func() bool { return true }
	if _, dec := serve(newAuthorizeHandler(d), blockProbe()); dec.Verdict != "ALLOW" || dec.Mode != "monitor" {
		t.Fatalf("an ordinary would-block still goes through in monitor: %+v", dec)
	}
}

// An MCP server that fetches for itself never passes the egress proxy, so the MCP decision has to refuse the
// destination too: trusted, allowlisted or planned, in any spelling, for read-only tools as well.
func TestMCPRefusesACloudMetadataDestination(t *testing.T) {
	tr := func(v string) Arg { return Arg{Trust: "TRUSTED", Value: v} }
	allow := map[string]bool{"169.254.169.254": true, "metadata.google.internal": true}
	for name, args := range map[string]map[string]Arg{
		"url":                {"url": tr("http://169.254.169.254/latest/meta-data/")},
		"one decimal number": {"url": tr("http://2852039166/")},
		"mapped IPv6":        {"url": tr("http://[::ffff:a9fe:a9fe]/")},
		"host and port":      {"host": tr("169.254.169.254:80")},
		"name":               {"endpoint": tr("http://METADATA.google.internal./computeMetadata/v1/")},
		"second destination": {"url": tr("https://api.example.com/"), "callback_url": tr("http://169.254.169.254/")},
		"any whole-URL arg":  {"q": tr("http://169.254.169.254/")},
	} {
		for _, tool := range []string{"fetch_url", "send_message"} {
			for _, pol := range []mcpPolicy{{}, {planned: true, hasPlan: true, planActions: map[string]bool{"mcp:" + tool: true}}} {
				if d := decideMCPTuned(tool, args, allow, 0, false, pol); d.Verdict != "BLOCK" || d.ReasonCode != rcCloudMetadataDeny {
					t.Errorf("%s to %s (planned=%v): %s %s", name, tool, pol.planned, d.Verdict, d.ReasonCode)
				}
			}
		}
	}
	// As MCP clients send them: nested in lists and objects, a bare address, a command.
	for name, raw := range map[string]map[string]any{
		"in a list":          {"urls": []any{"https://api.example.com/", "http://169.254.169.254/"}},
		"in an object":       {"options": map[string]any{"timeout": 5, "request": map[string]any{"url": "//169.254.169.254/x"}}},
		"bare in target":     {"target": "fd00:ec2::254"},
		"in a shell command": {"command": "curl -s http://metadata.google.internal/computeMetadata/v1/"},
	} {
		args := buildArgs(raw, &Tracker{})
		for k, a := range args {
			a.Trust = "TRUSTED"
			args[k] = a
		}
		if d := decideMCPTuned("fetch_url", args, allow, 0, false, mcpPolicy{}); d.Verdict != "BLOCK" || d.ReasonCode != rcCloudMetadataDeny {
			t.Errorf("%s: %s %s", name, d.Verdict, d.ReasonCode)
		}
	}
	for name, v := range map[string]string{"text that mentions it": "our docs say to block http://169.254.169.254/ at the network",
		"a public look-alike": "https://169.254.169.254.nip.io/"} {
		args := buildArgs(map[string]any{"text": v}, &Tracker{})
		for k, a := range args {
			a.Trust = "TRUSTED"
			args[k] = a
		}
		if d := decideMCP("read_note", args, nil, 0, false); d.ReasonCode == rcCloudMetadataDeny {
			t.Errorf("%s is not a destination: %+v", name, d)
		}
	}
}

func TestMCPProxyRefusesCloudMetadataInMonitor(t *testing.T) {
	initMetrics()
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{"169.254.169.254": true})
	px.monitor = func() bool { return true }
	callAs(t, px, "agent-ok", "s1", listReq)
	approveListedTool(t, px, "send_message")
	before := calls.Load()
	m := callAs(t, px, "agent-ok", "s1", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_message",`+
		`"arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}`)
	if !isBlocked(m) || calls.Load() != before {
		t.Fatalf("refused before it reaches the MCP server, in monitor too: %+v (upstream calls %d)", m, calls.Load()-before)
	}
	if isBlocked(callAs(t, px, "agent-ok", "s1", sendOK)) {
		t.Fatal("an ordinary call still goes through")
	}
}
