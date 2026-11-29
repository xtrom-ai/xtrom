// OTLP/HTTP JSON exporter tests.
//
// These tests pin the WIRE contract (attribute shape, endpoint path,
// header injection, backpressure behavior). If you change the spec-
// mandated key names ("stringValue", "intValue", "resourceSpans", …)
// customer collectors break silently; that's why they're asserted here
// instead of only in an integration test.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestOTLPExporter_PostsToTracesPath — the OTLP/HTTP spec pins
// /v1/traces. Customer collectors will refuse anything else.
func TestOTLPExporter_PostsToTracesPath(t *testing.T) {
	var seenPath atomic.Value
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath.Store(r.URL.Path)
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	e := NewOTLPHTTPExporter(srv.URL, nil, 16)
	if e == nil {
		t.Fatal("exporter should not be nil for a valid endpoint")
	}
	e.Export(spanName, map[string]any{"xtrom.tenant": "alpha"})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("exporter did not POST within 2s")
	}
	if got := seenPath.Load(); got != "/v1/traces" {
		t.Errorf("wire path = %v, want /v1/traces", got)
	}
}

// TestOTLPExporter_EmptyEndpointDisablesExporter — mis- or unset
// XTROM_OTEL_OTLP_ENDPOINT must NOT leak a live goroutine. NewOTelSink
// treats nil as "opt out"; here we prove the nil is what comes back.
func TestOTLPExporter_EmptyEndpointDisablesExporter(t *testing.T) {
	if e := NewOTLPHTTPExporter("", nil, 16); e != nil {
		t.Errorf("empty endpoint should return nil, got %+v", e)
	}
	if e := NewOTLPHTTPExporter("   ", nil, 16); e != nil {
		t.Errorf("whitespace endpoint should return nil, got %+v", e)
	}
}

// TestOTLPExporter_HeadersInjected — customer collectors typically
// require an auth header (Bearer / API key). If we drop the header the
// collector 401s and every span is silently lost.
func TestOTLPExporter_HeadersInjected(t *testing.T) {
	var mu sync.Mutex
	got := ""
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Get("Authorization")
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	e := NewOTLPHTTPExporter(srv.URL, map[string]string{"Authorization": "Bearer xyz"}, 16)
	e.Export(spanName, map[string]any{"xtrom.tenant": "alpha"})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("no POST arrived")
	}
	mu.Lock()
	defer mu.Unlock()
	if got != "Bearer xyz" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer xyz")
	}
}

// TestOTLPExporter_EnvelopeShape — pin every spec-mandated key so a
// rename here is caught before it ships. The frozen v1 attribute keys
// live in otel.go; this test asserts they land in the OTLP shape a
// collector expects (KeyValue array under attributes, string/int
// discriminated values).
func TestOTLPExporter_EnvelopeShape(t *testing.T) {
	var body []byte
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	e := NewOTLPHTTPExporter(srv.URL, nil, 16)
	e.Export(spanName, map[string]any{
		"xtrom.schema_version": 1,
		"xtrom.tenant":         "alpha-demo",
		"xtrom.agent":          "svc-demo",
		"xtrom.verdict":        "ALLOW",
	})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("no POST arrived")
	}

	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("body was not JSON: %v — %s", err, string(body))
	}
	// Top-level shape.
	rs, ok := envelope["resourceSpans"].([]any)
	if !ok || len(rs) != 1 {
		t.Fatalf("resourceSpans missing/wrong: %v", envelope)
	}
	rs0 := rs[0].(map[string]any)
	if _, ok := rs0["resource"].(map[string]any); !ok {
		t.Fatal("resource missing")
	}
	scopeSpans, ok := rs0["scopeSpans"].([]any)
	if !ok || len(scopeSpans) != 1 {
		t.Fatal("scopeSpans missing/wrong")
	}
	spans, ok := scopeSpans[0].(map[string]any)["spans"].([]any)
	if !ok || len(spans) != 1 {
		t.Fatal("spans missing/wrong")
	}
	span := spans[0].(map[string]any)
	if span["name"] != spanName {
		t.Errorf("span name = %v, want %v", span["name"], spanName)
	}
	attrs, ok := span["attributes"].([]any)
	if !ok {
		t.Fatal("attributes missing")
	}
	// First attr must be xtrom.schema_version (frozen order) with intValue.
	first := attrs[0].(map[string]any)
	if first["key"] != "xtrom.schema_version" {
		t.Errorf("first attr key = %v, want xtrom.schema_version (frozen order broken)", first["key"])
	}
	firstVal := first["value"].(map[string]any)
	if _, has := firstVal["intValue"]; !has {
		t.Errorf("schema_version should serialize as intValue, got %v", firstVal)
	}
	// A known string attribute must serialize as stringValue.
	for _, a := range attrs {
		m := a.(map[string]any)
		if m["key"] == "xtrom.tenant" {
			v := m["value"].(map[string]any)
			if v["stringValue"] != "alpha-demo" {
				t.Errorf("tenant stringValue = %v, want alpha-demo", v)
			}
		}
	}
}

// TestOTLPExporter_DropsUnderBackpressure — if the collector is slow
// enforcement must NOT wait. Fill the buffer, prove the extras drop.
func TestOTLPExporter_DropsUnderBackpressure(t *testing.T) {
	// A hanging server — never responds, so drain blocks in POST.
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-hang
	}))
	defer func() { close(hang); srv.Close() }()

	e := NewOTLPHTTPExporter(srv.URL, nil, 2)
	// First span goes into POST + hangs. Next 2 fill the channel. Any
	// beyond that must drop.
	for i := 0; i < 20; i++ {
		e.Export(spanName, map[string]any{"xtrom.tenant": "alpha"})
	}
	// Give the goroutine a moment to pull the first span out.
	time.Sleep(50 * time.Millisecond)
	if e.Dropped() == 0 {
		t.Errorf("expected drops under a hanging collector, got Dropped()=0")
	}
}

// TestParseOTLPHeaders — the env-var format is customer-facing so we
// pin it here. Malformed entries are skipped, not fatal.
func TestParseOTLPHeaders(t *testing.T) {
	cases := []struct {
		in   string
		want map[string]string
	}{
		{"", nil},
		{"   ", nil},
		{"authorization=Bearer x", map[string]string{"authorization": "Bearer x"}},
		{"a=1, b=2 ,c=3", map[string]string{"a": "1", "b": "2", "c": "3"}},
		{"noequals,ok=1", map[string]string{"ok": "1"}},
		{"=novalue,ok=1", map[string]string{"ok": "1"}},
	}
	for _, c := range cases {
		got := parseOTLPHeaders(c.in)
		if len(got) != len(c.want) {
			t.Errorf("parse(%q) len=%d, want %d", c.in, len(got), len(c.want))
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("parse(%q)[%s]=%q, want %q", c.in, k, got[k], v)
			}
		}
	}
}

// TestOTLPExporter_ExtrasEmittedAfterFrozenKeys — attribute ordering
// matters for replay/snapshot testing on the collector side. Frozen
// keys first (in their declared order), extras alphabetically.
func TestOTLPExporter_ExtrasEmittedAfterFrozenKeys(t *testing.T) {
	attrs := toOTLPAttributes(map[string]any{
		"xtrom.tenant":  "alpha",
		"xtrom.verdict": "ALLOW",
		"xtrom.extra.z": "z",
		"xtrom.extra.a": "a",
		"xtrom.extra.m": "m",
	})
	keys := make([]string, 0, len(attrs))
	for _, a := range attrs {
		keys = append(keys, a.(map[string]any)["key"].(string))
	}
	// tenant + verdict must precede any extra.
	joined := strings.Join(keys, ",")
	tenantIdx := indexOf(keys, "xtrom.tenant")
	verdictIdx := indexOf(keys, "xtrom.verdict")
	extraA := indexOf(keys, "xtrom.extra.a")
	if tenantIdx < 0 || verdictIdx < 0 || extraA < 0 {
		t.Fatalf("missing key in %v", joined)
	}
	if tenantIdx > extraA || verdictIdx > extraA {
		t.Errorf("frozen keys must precede extras: %v", joined)
	}
	// Extras must be alphabetical.
	extraM := indexOf(keys, "xtrom.extra.m")
	extraZ := indexOf(keys, "xtrom.extra.z")
	if !(extraA < extraM && extraM < extraZ) {
		t.Errorf("extras not alphabetical: %v", joined)
	}
}

func indexOf(s []string, target string) int {
	for i, v := range s {
		if v == target {
			return i
		}
	}
	return -1
}
