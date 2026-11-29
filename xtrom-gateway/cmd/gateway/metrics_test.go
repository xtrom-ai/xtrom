package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestCounter_IncrementsAndRendersProm(t *testing.T) {
	r := &Registry{}
	c := r.NewCounter("xtrom_test_total", "help text", "label", "a")
	c.Inc()
	c.Inc()
	c.Inc()
	var buf bytes.Buffer
	r.Write(&buf)
	got := buf.String()
	if !strings.Contains(got, `# HELP xtrom_test_total help text`) {
		t.Fatalf("missing HELP: %s", got)
	}
	if !strings.Contains(got, `# TYPE xtrom_test_total counter`) {
		t.Fatalf("missing TYPE: %s", got)
	}
	if !strings.Contains(got, `xtrom_test_total{label="a"} 3`) {
		t.Fatalf("bad counter line: %s", got)
	}
}

func TestHistogram_ObservationsAccumulateIntoCumulativeBuckets(t *testing.T) {
	// Prom histograms are cumulative: every bucket at index ≥ the observation's
	// bucket receives a +1. Verify that invariant explicitly — a naive impl
	// that only bumps the found bucket is a very silently-broken histogram.
	r := &Registry{}
	h := r.NewHistogram("xtrom_test_seconds", "help", []float64{0.001, 0.01, 0.1})
	h.Observe(0.0005) // → bucket 0 (0.001) and above
	h.Observe(0.05)   // → bucket 2 (0.1) and above
	var buf bytes.Buffer
	r.Write(&buf)
	got := buf.String()
	for _, want := range []string{
		`xtrom_test_seconds_bucket{le="0.001"} 1`,
		`xtrom_test_seconds_bucket{le="0.01"} 1`,
		`xtrom_test_seconds_bucket{le="0.1"} 2`,
		`xtrom_test_seconds_bucket{le="+Inf"} 2`,
		`xtrom_test_seconds_count 2`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if !strings.Contains(got, `xtrom_test_seconds_sum 0.0505`) {
		t.Fatalf("sum wrong: %s", got)
	}
}

func TestHistogram_ObservationBelowAllBucketsStillFlowsToPlusInf(t *testing.T) {
	r := &Registry{}
	h := r.NewHistogram("h_seconds", "h", []float64{0.001})
	h.Observe(0.0001)
	var buf bytes.Buffer
	r.Write(&buf)
	got := buf.String()
	if !strings.Contains(got, `h_seconds_bucket{le="0.001"} 1`) {
		t.Fatalf("bucket miss: %s", got)
	}
	if !strings.Contains(got, `h_seconds_bucket{le="+Inf"} 1`) {
		t.Fatalf("+Inf miss: %s", got)
	}
}

func TestHistogram_ObservationAboveAllBucketsOnlyHitsPlusInf(t *testing.T) {
	r := &Registry{}
	h := r.NewHistogram("h_seconds", "h", []float64{0.001, 0.01})
	h.Observe(1.0) // above the largest bucket
	var buf bytes.Buffer
	r.Write(&buf)
	got := buf.String()
	if !strings.Contains(got, `h_seconds_bucket{le="0.001"} 0`) {
		t.Fatalf("0.001 must be 0: %s", got)
	}
	if !strings.Contains(got, `h_seconds_bucket{le="0.01"} 0`) {
		t.Fatalf("0.01 must be 0: %s", got)
	}
	if !strings.Contains(got, `h_seconds_bucket{le="+Inf"} 1`) {
		t.Fatalf("+Inf must be 1: %s", got)
	}
}

func TestRegistry_MultipleLabelSetsShareSameHelpAndType(t *testing.T) {
	// Prom scrape parsers reject re-declared HELP/TYPE for the same metric name.
	// Our registry must emit HELP/TYPE ONCE per metric name even when several
	// counters share it with different label sets.
	r := &Registry{}
	r.NewCounter("xtrom_authorize_total", "verdict counter", "verdict", "ALLOW").Inc()
	r.NewCounter("xtrom_authorize_total", "verdict counter", "verdict", "BLOCK").Inc()
	var buf bytes.Buffer
	r.Write(&buf)
	got := buf.String()
	if n := strings.Count(got, `# HELP xtrom_authorize_total`); n != 1 {
		t.Fatalf("want 1 HELP, got %d in\n%s", n, got)
	}
	if n := strings.Count(got, `# TYPE xtrom_authorize_total`); n != 1 {
		t.Fatalf("want 1 TYPE, got %d in\n%s", n, got)
	}
	if !strings.Contains(got, `xtrom_authorize_total{verdict="ALLOW"} 1`) ||
		!strings.Contains(got, `xtrom_authorize_total{verdict="BLOCK"} 1`) {
		t.Fatalf("both label-sets must render: %s", got)
	}
}

func TestRecordAuthorize_BumpsVerdictCounterAndHistogram(t *testing.T) {
	// Integration between the gateway helper and the registry. Two calls with
	// different verdicts must each land in their bucket AND both contribute to
	// the shared duration histogram.
	// NB: the singletons are module-globals; the previous tests use their own
	// local Registry. This test proves the wiring for the ones the handler uses.
	// Reset by re-invoking initMetrics is not necessary — the sync.Once means
	// it stays initialised across tests and counters just accumulate.
	initMetrics()
	beforeAllow := authzTotal["ALLOW"].value.Load()
	beforeBlock := authzTotal["BLOCK"].value.Load()
	beforeCount := authzDuration.count.Load()

	recordAuthorize("ALLOW", time.Now().Add(-1*time.Millisecond))
	recordAuthorize("BLOCK", time.Now().Add(-5*time.Millisecond))
	// An unknown verdict must NOT panic and must NOT touch any counter.
	recordAuthorize("BOGUS", time.Now())

	if got := authzTotal["ALLOW"].value.Load() - beforeAllow; got != 1 {
		t.Fatalf("ALLOW delta = %d, want 1", got)
	}
	if got := authzTotal["BLOCK"].value.Load() - beforeBlock; got != 1 {
		t.Fatalf("BLOCK delta = %d, want 1", got)
	}
	if got := authzDuration.count.Load() - beforeCount; got != 3 {
		t.Fatalf("duration count delta = %d, want 3 (all three observe, even BOGUS)", got)
	}
}

func TestEscapeLabelValue_HandlesQuotesBackslashesNewlines(t *testing.T) {
	// Prom text format: label values are quoted strings that must escape
	// backslash, double-quote, and newline. Anything less will break parsers.
	in := "a\\b\"c\nd"
	got := escapeLabelValue(in)
	if got != `a\\b\"c\nd` {
		t.Fatalf("escape wrong: %q", got)
	}
}
