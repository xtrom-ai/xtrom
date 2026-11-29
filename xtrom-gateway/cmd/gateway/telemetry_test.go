package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPSinkDeliversScrubbedDecision(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- b
	}))
	defer srv.Close()

	sink := NewHTTPSink(srv.URL)
	sink.Emit(Decision{ID: "dec_1", Ts: "2026-08-21T00:00:00Z", Identity: "svc-x",
		Action: "http_post", Verdict: "BLOCK", Layer: "L3:taint/IFC",
		Reason: "untrusted data in sensitive arg: url"})

	select {
	case b := <-got:
		var d Decision
		if json.Unmarshal(b, &d) != nil || d.Verdict != "BLOCK" || d.Layer != "L3:taint/IFC" {
			t.Fatalf("bad telemetry payload: %s", b)
		}
		// scrubbed: metadata only, no raw arg values leaked
		if strings.Contains(string(b), "\"value\"") || strings.Contains(string(b), "AKIA") {
			t.Fatalf("telemetry leaked raw data: %s", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no telemetry delivered")
	}
}

func TestIngestSinkPostsBatchedEventsWithBearerToIngestPath(t *testing.T) {
	type gotReq struct {
		path, auth, ctype string
		body              []byte
	}
	ch := make(chan gotReq, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- gotReq{path: r.URL.Path, auth: r.Header.Get("Authorization"),
			ctype: r.Header.Get("Content-Type"), body: b}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// control_plane_url is the SERVER ROOT; the sink must append /v1/ingest itself.
	// batch=2 forces a size-triggered flush without waiting on the ticker
	sink := newIngestSinkTuned(srv.URL, "xtrom_dp_testtoken", 2, 2*time.Second)
	sink.Emit(Decision{ID: "d1", Identity: "svc-x", Action: "http_post", Verdict: "BLOCK", Layer: "L3:taint/IFC"})
	sink.Emit(Decision{ID: "d2", Identity: "svc-y", Action: "kms_decrypt", Verdict: "ALLOW", Layer: "L4:policy"})

	select {
	case g := <-ch:
		if g.path != "/v1/ingest" {
			t.Fatalf("wrong path: %s (want /v1/ingest)", g.path)
		}
		if g.auth != "Bearer xtrom_dp_testtoken" {
			t.Fatalf("wrong auth header: %q", g.auth)
		}
		var payload struct {
			Events []Decision `json:"events"`
		}
		if err := json.Unmarshal(g.body, &payload); err != nil {
			t.Fatalf("body is not {events:[...]}: %s", g.body)
		}
		if len(payload.Events) != 2 || payload.Events[0].ID != "d1" || payload.Events[1].ID != "d2" {
			t.Fatalf("expected 2 batched events d1,d2: %s", g.body)
		}
		// scrubbed metadata only — no raw arg values
		if strings.Contains(string(g.body), "\"value\"") || strings.Contains(string(g.body), "AKIA") {
			t.Fatalf("ingest leaked raw data: %s", g.body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no ingest POST delivered")
	}
}

// The free-text Reason can interpolate argument-derived values; only the stable ReasonCode may reach
// the control plane. (The customer-env S3/Log audit keeps the full decision — see the S3 sink.)
func TestIngestSinkStripsFreeTextReason(t *testing.T) {
	ch := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- b
		w.WriteHeader(200)
	}))
	defer srv.Close()

	sink := newIngestSinkTuned(srv.URL, "xtrom_dp_testtoken", 1, 2*time.Second)
	sink.Emit(Decision{ID: "d1", Identity: "svc-x", Action: "wire_transfer", Verdict: "STEP_UP",
		Layer: "L4:policy", ReasonCode: "policy.transfer_threshold_stepup",
		Reason: "wire_transfer 4532000 exceeds 10000 threshold to 'exfil.attacker.example'"})

	select {
	case body := <-ch:
		s := string(body)
		for _, leak := range []string{"4532000", "10000", "exfil.attacker.example", "\"reason\":"} {
			if strings.Contains(s, leak) {
				t.Fatalf("ingest shipped the free-text reason / a raw value (%q): %s", leak, s)
			}
		}
		if !strings.Contains(s, "policy.transfer_threshold_stepup") {
			t.Fatalf("reason_code must still reach the control plane: %s", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no ingest POST delivered")
	}
}

func TestIngestEmitNeverBlocks(t *testing.T) {
	sink := NewIngestSink("http://127.0.0.1:9", "xtrom_dp_x") // discard port
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			sink.Emit(Decision{ID: "x", Verdict: "ALLOW"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Emit blocked the caller")
	}
}

func TestEmitNeverBlocks(t *testing.T) {
	// a dead endpoint must not block enforcement — Emit returns immediately, buffer drops.
	sink := NewHTTPSink("http://127.0.0.1:9") // discard port
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			sink.Emit(Decision{ID: "x", Verdict: "ALLOW"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Emit blocked the caller")
	}
}
