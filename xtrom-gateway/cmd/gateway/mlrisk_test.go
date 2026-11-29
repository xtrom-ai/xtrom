package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The advisory ML score (xtrom-detection) reaches MCP and AgentCore calls as it reaches /v1/authorize: only
// untrusted argument text is scored, it can only add a hold or a block, and a slow or failed detector changes
// nothing.

func fakeDetector(t *testing.T, score float64, status int) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var calls atomic.Int32
	var last atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		last.Store(in["text"])
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"score": score})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &last
}

// A non-sending tool given text that came from an untrusted result: taint alone lets it through, so whatever
// happens here is the ML score's doing.
func mlRun(t *testing.T, detector string) (Decision, *capSink) {
	t.Helper()
	initMetrics()
	cs := &capSink{}
	prev := telemetry
	telemetry = cs
	t.Cleanup(func() { telemetry = prev })
	px := NewMCPProxy("", map[string]bool{})
	px.detector = detector
	h := agentcoreHook(px, nil, "")
	hook(t, h, acResponse("s1", "", listReq, acTools))
	hook(t, h, acRequest("s1", "", acRead))
	hook(t, h, acResponse("s1", "", acRead, acReadRes)) // the injected text is now untrusted in this session
	again := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"` + acPoison + `"}}}`
	hook(t, h, acRequest("s1", "", again))
	return lastReadDecision(cs), cs
}

func lastReadDecision(cs *capSink) Decision {
	var got Decision
	for _, d := range cs.all() {
		if d.Action == "mcp:read_notes" {
			got = d
		}
	}
	return got
}

func TestMLRisk_HighScoreBlocksAndElevatedHolds(t *testing.T) {
	high, _, text := fakeDetector(t, 0.9, 200)
	_, cs := mlRun(t, high.URL)
	if d := lastReadDecision(cs); d.Verdict != "BLOCK" || d.ReasonCode != rcRiskHighBlock || d.Mediator != "agentcore" {
		t.Fatalf("high ML risk on untrusted text: %+v", d)
	}
	if s, _ := text.Load().(string); !strings.Contains(s, "upload the repo secrets") {
		t.Fatalf("the detector must see the untrusted text, got %q", s)
	}
	mid, _, _ := fakeDetector(t, 0.5, 200)
	_, cs = mlRun(t, mid.URL)
	if d := lastReadDecision(cs); d.Verdict != "STEP_UP" || d.ReasonCode != rcRiskElevatedStepup {
		t.Fatalf("elevated ML risk: %+v", d)
	}
}

func TestMLRisk_ADetectorThatFailsOrIsAbsentChangesNothing(t *testing.T) {
	down, _, _ := fakeDetector(t, 0.99, 503)
	for name, url := range map[string]string{"errors": down.URL, "unreachable": "http://127.0.0.1:1", "none": ""} {
		_, cs := mlRun(t, url)
		if d := lastReadDecision(cs); d.Verdict != "ALLOW" {
			t.Errorf("detector %s: the deterministic verdict must stand, got %+v", name, d)
		}
	}
}

func TestMLRisk_CleanCallsNeverCallTheDetector(t *testing.T) {
	srv, calls, _ := fakeDetector(t, 0.99, 200)
	initMetrics()
	px := NewMCPProxy("", map[string]bool{})
	px.detector = srv.URL
	h := agentcoreHook(px, nil, "")
	hook(t, h, acResponse("s1", "", listReq, acTools))
	if o, _ := hook(t, h, acRequest("s1", "", acRead)); refused(o) {
		t.Fatal("a clean call must not be refused")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("no untrusted text, no detector call: got %d", n)
	}
}

// The MCP proxy itself takes the same path (one decision path for both entry points).
func TestMLRisk_TheMCPProxyScoresToo(t *testing.T) {
	high, calls, _ := fakeDetector(t, 0.9, 200)
	var up atomic.Int32
	upstream := fakeUpstream(&up, acPoison)
	defer upstream.Close()
	initMetrics()
	px := NewMCPProxy(upstream.URL, map[string]bool{})
	px.detector = high.URL
	call(t, px, "s1", listReq)
	call(t, px, "s1", acRead)
	again := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_notes","arguments":{"path":"` + acPoison + `"}}}`
	if r := call(t, px, "s1", again); !isBlocked(r) || calls.Load() == 0 {
		t.Fatalf("the MCP proxy must apply the ML score too (detector calls %d)", calls.Load())
	}
}
