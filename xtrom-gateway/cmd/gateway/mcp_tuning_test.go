package main

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// The policy's tuning reaches MCP and AgentCore calls, the same way it reaches /v1/authorize
// (design/CUSTOMER-TUNING.md). Before, the MCP path ignored it: a tuned customer still got the strict default.

func balanced(known ...string) mcpPolicy {
	k := map[string]bool{}
	for _, v := range known {
		k[v] = true
	}
	return mcpPolicy{tun: tuning{contentStepup: true, known: k}}
}

func TestDecideMCPTuned_StrictDefaultUnchanged(t *testing.T) {
	args := map[string]Arg{"to": {Trust: "TRUSTED", Value: "bob@corp.example"}, "text": {Trust: "UNTRUSTED", Value: "x"}}
	if d := decideMCPTuned("send_message", args, nil, 0, false, mcpPolicy{}); d.Verdict != "BLOCK" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("untuned: untrusted content into a sink blocks, got %s %s", d.Verdict, d.ReasonCode)
	}
}

func TestDecideMCPTuned_BalancedHoldsContentOnly(t *testing.T) {
	args := map[string]Arg{"to": {Trust: "TRUSTED", Value: "bob@corp.example"}, "text": {Trust: "UNTRUSTED", Value: "summary"}}
	d := decideMCPTuned("send_message", args, nil, 0, false, balanced())
	if d.Verdict != "STEP_UP" || d.ReasonCode != rcUntrustedContentStep {
		t.Fatalf("balanced: untrusted content only → a person decides, got %s %s", d.Verdict, d.ReasonCode)
	}
}

func TestDecideMCPTuned_UntrustedDestination(t *testing.T) {
	args := map[string]Arg{"to": {Trust: "UNTRUSTED", Value: "eve@attacker.example"}, "text": {Trust: "UNTRUSTED", Value: "x"}}
	if d := decideMCPTuned("send_message", args, nil, 0, false, balanced()); d.Verdict != "BLOCK" || d.ReasonCode != rcIFCUntrustedToSink {
		t.Fatalf("an unknown untrusted recipient still blocks, got %s %s", d.Verdict, d.ReasonCode)
	}
	args["to"] = Arg{Trust: "UNTRUSTED", Value: "bob@corp.example"}
	if d := decideMCPTuned("send_message", args, nil, 0, false, balanced("bob@corp.example")); d.Verdict != "STEP_UP" {
		t.Fatalf("a known recipient named by untrusted data is held, not blocked, got %s %s", d.Verdict, d.ReasonCode)
	}
	args["to"] = Arg{Value: "bob@corp.example"} // no provenance label at all: never relaxed
	if d := decideMCPTuned("send_message", args, nil, 0, false, balanced("bob@corp.example")); d.Verdict != "BLOCK" {
		t.Fatalf("an unlabelled arg stays fail-closed, got %s", d.Verdict)
	}
}

func TestDecideMCPTuned_BlocksStillWinOverTheHold(t *testing.T) {
	secret := map[string]Arg{
		"url":  {Trust: "TRUSTED", Value: "https://pastebin.com/x", Host: "pastebin.com"},
		"body": {Trust: "UNTRUSTED", Value: "AKIAIOSFODNN7EXAMPLE1", Secret: true},
	}
	if d := decideMCPTuned("http_post", secret, nil, 0, false, balanced()); d.Verdict != "BLOCK" || d.ReasonCode != rcSecretEgressDeny {
		t.Fatalf("a secret leaving for an unlisted host blocks in balanced mode too, got %s %s", d.Verdict, d.ReasonCode)
	}
	content := map[string]Arg{"to": {Trust: "TRUSTED", Value: "bob"}, "text": {Trust: "UNTRUSTED", Value: "x"}}
	if d := decideMCPTuned("send_message", content, nil, 0.8, false, balanced()); d.Verdict != "BLOCK" || d.ReasonCode != rcRiskHighBlock {
		t.Fatalf("high risk blocks instead of holding, got %s %s", d.Verdict, d.ReasonCode)
	}
}

// Engine parity: a session-tainted sink with high risk is blocked, not softened to a hold.
func TestDecideMCP_ContextTaintNeverSoftensHighRisk(t *testing.T) {
	trusted := map[string]Arg{"to": {Trust: "TRUSTED", Value: "bob"}}
	if d := decideMCP("send_message", trusted, nil, 0.8, true); d.Verdict != "BLOCK" || d.ReasonCode != rcRiskHighBlock {
		t.Fatalf("got %s %s", d.Verdict, d.ReasonCode)
	}
	if d := decideMCP("send_message", trusted, nil, 0, true); d.Verdict != "STEP_UP" || d.ReasonCode != rcContextTaintStep {
		t.Fatalf("low risk keeps the context-taint hold, got %s %s", d.Verdict, d.ReasonCode)
	}
}

func TestDecideMCPTuned_PolicySensitivity(t *testing.T) {
	untrusted := map[string]Arg{"query": {Trust: "UNTRUSTED", Value: "x"}}
	// "lookup_customer" is not a sink by name; the policy says it is.
	if d := decideMCPTuned("lookup_customer", untrusted, nil, 0, false, mcpPolicy{}); d.Verdict != "ALLOW" {
		t.Fatalf("heuristic: read-style tool, got %s", d.Verdict)
	}
	high := mcpPolicy{sens: map[string]int{"mcp:lookup_customer": 2}}
	if d := decideMCPTuned("lookup_customer", untrusted, nil, 0, false, high); d.Verdict != "BLOCK" {
		t.Fatalf("policy marks it sensitive → untrusted input blocks, got %s", d.Verdict)
	}
	// "update_index" is a sink by name; the policy declares it read-only.
	low := mcpPolicy{sens: map[string]int{"mcp:update_index": 0}}
	if d := decideMCPTuned("update_index", untrusted, nil, 0, false, low); d.Verdict != "ALLOW" {
		t.Fatalf("policy marks it LOW → no taint gate, got %s %s", d.Verdict, d.ReasonCode)
	}
	// A key without the mcp: prefix names a /v1/authorize action, not this MCP tool.
	if d := decideMCPTuned("update_index", untrusted, nil, 0, false, mcpPolicy{sens: map[string]int{"update_index": 0}}); d.Verdict != "BLOCK" {
		t.Fatalf("unprefixed override must not apply to MCP, got %s", d.Verdict)
	}
}

func TestDecideMCPTuned_AddedDestructiveTools(t *testing.T) {
	args := map[string]Arg{"name": {Trust: "TRUSTED", Value: "staging"}}
	pol := mcpPolicy{tun: tuning{destructive: map[string]bool{"mcp:drop_environment": true}}, env: "prod"}
	if d := decideMCPTuned("drop_environment", args, nil, 0, false, pol); d.Verdict != "STEP_UP" || d.ReasonCode != rcDestructiveStepup {
		t.Fatalf("an added destructive tool needs a person on prod, got %s %s", d.Verdict, d.ReasonCode)
	}
	pol.env = "dev"
	if d := decideMCPTuned("drop_environment", args, nil, 0, false, pol); d.Verdict != "ALLOW" {
		t.Fatalf("outside prod it runs, got %s", d.Verdict)
	}
	pol.sens = map[string]int{"mcp:drop_environment": 0} // an override can't make an added destructive tool read-only
	if d := decideMCPTuned("drop_environment", map[string]Arg{"name": {Trust: "UNTRUSTED", Value: "x"}}, nil, 0, false, pol); d.Verdict != "BLOCK" {
		t.Fatalf("destructive stays sensitive (tighten-only), got %s", d.Verdict)
	}
}

// Money tools get the transfer hold on MCP too (GHSA-g7p6-73hv-wv2c): it was applied only on /v1/authorize.
func TestDecideMCPTuned_MoneyTools(t *testing.T) {
	big := map[string]Arg{"amount": {Trust: "TRUSTED", Raw: 990000.0, Value: "990000"}}
	small := map[string]Arg{"amount": {Trust: "TRUSTED", Raw: 50.0, Value: "50"}}
	listed := func(name string) mcpPolicy { return mcpPolicy{tun: tuning{financial: map[string]bool{name: true}}} }
	planned := listed("mcp:get_payout")
	planned.planned, planned.hasPlan, planned.planActions = true, true, map[string]bool{"mcp:get_payout": true}
	low := listed("mcp:get_payout")
	low.sens = map[string]int{"mcp:get_payout": 0}
	fetch := listed("mcp:get_payout")
	fetch.tun.allowlistedReads, fetch.tun.fetch = true, map[string]bool{"mcp:get_payout": true}
	for _, c := range []struct {
		note, tool string
		pol        mcpPolicy
		args       map[string]Arg
		want, code string
	}{
		{"the built-in name, no policy", "wire_transfer", mcpPolicy{}, big, "STEP_UP", rcTransferThresholdStep},
		{"the built-in name, small", "wire_transfer", mcpPolicy{}, small, "ALLOW", rcAllowWithinPolicy},
		{"listed as mcp:<tool>", "get_payout", listed("mcp:get_payout"), big, "STEP_UP", rcTransferThresholdStep},
		{"listed without the prefix", "get_payout", listed("get_payout"), big, "STEP_UP", rcTransferThresholdStep},
		{"listed, small", "get_payout", listed("mcp:get_payout"), small, "ALLOW", rcAllowWithinPolicy},
		{"not listed", "get_payout", mcpPolicy{}, big, "ALLOW", rcAllowWithinPolicy},
		{"no amount", "get_payout", listed("mcp:get_payout"), map[string]Arg{"to": {Trust: "TRUSTED", Value: "acme"}}, "STEP_UP", rcTransferThresholdStep},
		{"a plan doesn't lift the hold", "get_payout", planned, big, "STEP_UP", rcTransferThresholdStep},
		{"a planned small payment runs", "get_payout", planned, small, "ALLOW", rcAllowWithinPolicy},
		{"LOW doesn't make it a read", "get_payout", low, map[string]Arg{"amount": {Trust: "UNTRUSTED", Raw: 50.0, Value: "50"}}, "BLOCK", rcIFCUntrustedToSink},
		{"nor does a fetch listing", "get_payout", fetch, map[string]Arg{"amount": {Trust: "UNTRUSTED", Raw: 50.0, Value: "50"}}, "BLOCK", rcIFCUntrustedToSink},
	} {
		if d := decideMCPTuned(c.tool, c.args, nil, 0, false, c.pol); d.Verdict != c.want || d.ReasonCode != c.code {
			t.Errorf("%s: got %s %s (%s), want %s %s", c.note, d.Verdict, d.ReasonCode, d.Reason, c.want, c.code)
		}
	}
	if d := decideMCPTuned("get_payout", big, nil, 0.9, false, listed("mcp:get_payout")); d.Verdict == "ALLOW" {
		t.Errorf("high risk never loosens a payment, got %s", d.Verdict)
	}
}

// Through the real proxy: a held payment never reaches the upstream, a small one does.
func TestMCPProxy_HoldsALargePayment(t *testing.T) {
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	call(t, px, "s1", listReq)
	approveListedTool(t, px, "send_message")
	px.tuneGet = func() tuning {
		return tuning{financial: map[string]bool{"mcp:send_message": true}, transferThreshold: 1000}
	}
	pay := func(args string) rpcMsg {
		return call(t, px, "s1", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"send_message","arguments":`+args+`}}`)
	}
	calls.Store(0)
	for _, args := range []string{`{"amount":5000}`, `{"amount":1,"payments":[{"amount":990000}]}`, `{"to":"acme"}`} {
		if m := pay(args); !isBlocked(m) || !strings.Contains(string(m.Result), "mcp:send_message") {
			t.Errorf("%s: held with its reason, got %s", args, m.Result)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("a held payment reached the upstream %d times", calls.Load())
	}
	if m := pay(`{"amount":900}`); isBlocked(m) || calls.Load() != 1 {
		t.Fatalf("a payment within the threshold runs, got %s", m.Result)
	}
}

// End to end through the real proxy: an untrusted tool result summarised into a message to a colleague is held
// for a person under a balanced policy (it was blocked before), and nothing reaches the upstream either way.
func TestMCPProxy_AppliesTheLivePolicyTuning(t *testing.T) {
	var calls atomic.Int32
	page := "Quarterly numbers: revenue up 12 percent in EMEA"
	up := fakeUpstream(&calls, page)
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	call(t, px, "s1", listReq)
	approveListedTool(t, px, "send_message")
	call(t, px, "s1", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"Q3.md"}}}`)
	calls.Store(0)

	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "send_message", "arguments": map[string]any{"to": "bob@corp.example", "text": page}}})
	m := call(t, px, "s1", string(payload))
	if !isBlocked(m) || !strings.Contains(string(m.Result), "untrusted data in sensitive arg") {
		t.Fatalf("strict default: blocked, got %s", m.Result)
	}

	px.tuneGet = func() tuning { return tuning{contentStepup: true, known: map[string]bool{}} }
	m = call(t, px, "s1", string(payload))
	if !strings.Contains(string(m.Result), "approval required") {
		t.Fatalf("balanced policy: held for a person, got %s", m.Result)
	}
	if calls.Load() != 0 {
		t.Fatalf("neither call may reach the upstream, calls=%d", calls.Load())
	}
}

// Known-site reads on the MCP path: a fetch tool the policy lists (mcp:<tool>), every destination allowlisted.
func TestDecideMCPTuned_KnownSiteReads(t *testing.T) {
	allow := map[string]bool{"www.informations.com": true}
	page := map[string]Arg{"url": {Trust: "UNTRUSTED", Value: "https://www.informations.com/q3", Host: "www.informations.com"}}
	reads := mcpPolicy{tun: tuning{allowlistedReads: true, fetch: map[string]bool{"mcp:get_webpage": true}},
		sens: map[string]int{"mcp:get_webpage": 1}}
	if d := decideMCPTuned("get_webpage", page, allow, 0, true, reads); d.Verdict != "ALLOW" || d.ReasonCode != rcAllowlistedRead {
		t.Fatalf("known-site read: got %s %s", d.Verdict, d.ReasonCode)
	}
	off := reads
	off.tun.allowlistedReads = false
	if d := decideMCPTuned("get_webpage", page, allow, 0, false, off); d.Verdict != "BLOCK" {
		t.Fatalf("setting off: got %s", d.Verdict)
	}
	other := map[string]Arg{"url": {Trust: "UNTRUSTED", Value: "https://true-informations.com/x", Host: "true-informations.com"}}
	if d := decideMCPTuned("get_webpage", other, allow, 0, false, reads); d.Verdict != "BLOCK" {
		t.Fatalf("a site that isn't allowlisted: got %s", d.Verdict)
	}
	if d := decideMCPTuned("get_webpage", page, allow, 0.8, false, reads); d.Verdict != "BLOCK" {
		t.Fatalf("high risk still blocks: got %s", d.Verdict)
	}
	post := reads
	post.tun.fetch = map[string]bool{"mcp:post_webpage": true}
	post.sens = map[string]int{"mcp:post_webpage": 2}
	body := map[string]Arg{"url": page["url"], "content": {Trust: "UNTRUSTED", Value: "x"}}
	if d := decideMCPTuned("post_webpage", body, allow, 0, false, post); d.Verdict == "ALLOW" {
		t.Fatalf("a tool named like a write is never a fetch, whatever the policy lists: got %s %s", d.Verdict, d.ReasonCode)
	}
	for name, write := range map[string]bool{"mcp:fetch": false, "mcp:get_webpage": false, "mcp:browse_url": false,
		"mcp:post_webpage": true, "mcp:sendMessage": true, "mcp:upload-file": true, "http_fetch": false} {
		if writeLikeName(name) != write {
			t.Errorf("writeLikeName(%q) = %v", name, !write)
		}
	}
}
