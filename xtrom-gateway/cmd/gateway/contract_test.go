package main

// Cross-component contract: what the gateway really posts to the control plane's /v1/ingest.
//
// Every decision path (/v1/authorize, the MCP proxy, the AgentCore hook, the egress proxy, the fail-closed
// recovery) is driven for real, and the bodies the real IngestSink posts are captured. They are kept in
// product/contracts/ingest/gateway.json, and the control plane's test (tests/test_contract_ingest.py) feeds
// that file through its real ingest route: every decision must be stored, and every hold must become an
// approval. Each side is tested against the other's real output, so a field one side stops sending, or the
// other starts requiring, fails CI on both sides instead of in production.
//
// Changed the wire format on purpose? Regenerate: XTROM_UPDATE_CONTRACTS=1 go test ./cmd/gateway -run Contract

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const contractFile = "../../../contracts/ingest/gateway.json"

type contractScenario struct {
	Name   string            `json:"scenario"`
	Expect []string          `json:"expect"` // "action VERDICT" per decision, in order
	Posted []json.RawMessage `json:"posted"` // the exact /v1/ingest bodies
}

type contractDoc struct {
	About     string             `json:"about"`
	Scenarios []contractScenario `json:"scenarios"`
}

// captureIngest runs fn with the real IngestSink posting to a local control plane, and returns the bodies.
func captureIngest(t *testing.T, fn func()) []json.RawMessage {
	t.Helper()
	var mu sync.Mutex
	var bodies []json.RawMessage
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest" || r.Header.Get("authorization") != "Bearer contract-token" {
			t.Errorf("unexpected ingest request %s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, json.RawMessage(b))
		mu.Unlock()
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cp.Close()
	sink := newIngestSinkTuned(cp.URL, "contract-token", 50, time.Hour) // flushed explicitly below
	prev := telemetry
	telemetry = sink
	defer func() { telemetry = prev }()
	fn()
	if !sink.Flush(5 * time.Second) {
		t.Fatal("ingest sink did not deliver")
	}
	mu.Lock()
	defer mu.Unlock()
	return append([]json.RawMessage(nil), bodies...)
}

func contractScenarios(t *testing.T) []contractScenario {
	initMetrics()
	var out []contractScenario
	add := func(name string, expect []string, fn func()) {
		out = append(out, contractScenario{Name: name, Expect: expect, Posted: captureIngest(t, fn)})
	}

	add("authorize: block, hold and allow", []string{"http_post BLOCK", "rds_delete STEP_UP", "read_file ALLOW"}, func() {
		d := staticDeps()
		d.caps["rds_delete"] = true
		h := newAuthorizeHandler(d)
		serve(h, blockProbe())
		serve(h, httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(
			`{"identity":"svc-x","action":"rds_delete","args":{"db":{"trust":"TRUSTED","value":"prod"}}}`)))
		serve(h, allowProbe())
	})

	add("mcp proxy: injected result steered into a send", []string{"mcp:read_notes ALLOW", "mcp:send_message BLOCK"}, func() {
		var calls atomic.Int32
		up := fakeUpstream(&calls, acPoison)
		defer up.Close()
		px := NewMCPProxy(up.URL, map[string]bool{})
		px.agent = "svc-mcp"
		call(t, px, "s1", listReq)
		approveListedTool(t, px, "send_message")
		call(t, px, "s1", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"NOTES.md"}}}`)
		call(t, px, "s1", acSend)
	})

	add("mcp proxy: signed-in agent", []string{"mcp:read_notes ALLOW", "mcp:send_message BLOCK"}, func() {
		var calls atomic.Int32
		up := fakeUpstream(&calls, acPoison)
		defer up.Close()
		px := NewMCPProxy(up.URL, map[string]bool{})
		callAs(t, px, "agent-a", "s1", listReq)
		approveListedTool(t, px, "send_message")
		callAs(t, px, "agent-a", "s1", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"NOTES.md"}}}`)
		callAs(t, px, "agent-a", "s1", acSend)
	})

	add("agentcore hook: allowed call audited at its response, then a refused send",
		[]string{"mcp:read_notes ALLOW", "mcp:send_message BLOCK"}, func() {
			px := NewMCPProxy("", map[string]bool{})
			px.agent = "svc-agentcore"
			h := agentcoreHook(px, nil, "")
			hook(t, h, acResponse("s1", "", listReq, acTools))
			approveListedTool(t, px, "send_message")
			hook(t, h, acRequest("s1", "", acRead))
			hook(t, h, acResponse("s1", "", acRead, acReadRes))
			hook(t, h, acRequest("s1", "", acSend))
		})

	add("egress proxy: host off the allowlist", []string{"http_fetch BLOCK"}, func() {
		ep := newEgress(map[string]bool{"api.example.com": true}, true)
		ep.agent = "svc-egress"
		proxyRequest(t, ep, http.MethodGet, "http://exfil.example.net/x", "", nil)
	})

	add("jit: a grant issued, then revoked from the ledger", []string{"issue grant", "revoke grant"}, func() {
		b, _, _, _ := testBroker(t)
		b.emit = telemetry.(*IngestSink).EmitEvent // the real ingest path
		_, out := askAs(t, b, "svc-a", `{"role":"reader","ttl":900}`)
		g := out["grant"].(string)
		b.revokeAndReport(context.Background(), g, "svc-a", jitTestRole, "AROAEXAMPLEROLEID:xtrom-"+g,
			time.Now().Add(time.Hour), "ledger")
	})

	add("fail-closed: a panic is an audited block", []string{"unknown BLOCK"}, func() {
		failClosed("demo", func(http.ResponseWriter, *http.Request) { panic("contract") })(
			httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/authorize", nil))
	})
	return out
}

// normalized drops what changes on every run (ids, times, stream, sequence, and the call fingerprint, which
// is keyed per process) so the fixture only changes when the wire format does.
func normalized(t *testing.T, posted []json.RawMessage) any {
	t.Helper()
	var out []any
	for _, b := range posted {
		var body struct {
			Events []map[string]any `json:"events"`
		}
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatalf("ingest body is not {events: [...]}: %v", err)
		}
		for _, e := range body.Events {
			for _, k := range []string{"id", "ts", "stream", "seq", "call_fp", "grant", "session_id", "key_fp", "expires_at"} {
				if _, ok := e[k]; ok {
					e[k] = "<" + k + ">"
				}
			}
			out = append(out, e)
		}
	}
	return out
}

func TestContractGatewayIngest(t *testing.T) {
	got := contractScenarios(t)
	for _, s := range got {
		var seen []string
		for _, e := range normalized(t, s.Posted).([]any) {
			ev := e.(map[string]any)
			if ev["kind"] == "grant" {
				seen = append(seen, fmt.Sprint(ev["action"], " grant"))
				continue
			}
			seen = append(seen, fmt.Sprint(ev["action"], " ", ev["verdict"]))
		}
		if fmt.Sprint(seen) != fmt.Sprint(s.Expect) {
			t.Fatalf("%s: decisions %v, want %v", s.Name, seen, s.Expect)
		}
		for _, e := range normalized(t, s.Posted).([]any) {
			ev := e.(map[string]any)
			if ev["kind"] == "grant" {
				continue // a grant event: its own schema, checked by the control plane's contract test
			}
			if ev["id"] != "<id>" || ev["ts"] != "<ts>" || ev["tenant"] == nil || ev["identity"] == nil || ev["action"] == nil {
				t.Fatalf("%s: every decision needs id, ts, tenant, identity and action: %v", s.Name, ev)
			}
		}
	}
	if os.Getenv("XTROM_UPDATE_CONTRACTS") == "1" {
		doc := contractDoc{About: "What the gateway posts to /v1/ingest, per decision path. Generated by " +
			"xtrom-gateway/cmd/gateway/contract_test.go; consumed by the Xtrom control plane's ingest contract tests.",
			Scenarios: got}
		b, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.MkdirAll(filepath.Dir(contractFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(contractFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatalf("contract fixture missing (%v): XTROM_UPDATE_CONTRACTS=1 go test ./cmd/gateway -run Contract", err)
	}
	var want contractDoc
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want.Scenarios) != len(got) {
		t.Fatalf("contract has %d scenarios, the gateway produced %d: regenerate it", len(want.Scenarios), len(got))
	}
	for i := range got {
		g, _ := json.Marshal(normalized(t, got[i].Posted))
		w, _ := json.Marshal(normalized(t, want.Scenarios[i].Posted))
		if got[i].Name != want.Scenarios[i].Name || string(g) != string(w) {
			t.Fatalf("the gateway's ingest output changed for %q.\n got: %s\nwant: %s\nIf intended, regenerate "+
				"(XTROM_UPDATE_CONTRACTS=1 go test ./cmd/gateway -run Contract) so the control plane's contract test "+
				"checks the new shape.", got[i].Name, g, w)
		}
	}
}
