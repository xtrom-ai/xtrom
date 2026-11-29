package main

import (
	"net/http"
	"sort"
	"testing"
	"time"
)

// Latency evidence for the public claim "deterministic enforcement is sub-millisecond": the full
// in-process /v1/authorize path (JSON decode → L0 → L3 taint/IFC → L4 policy → audit emit → JSON
// encode), with no detector (the advisory ML call is network-bound and budgeted separately). Both a
// would-be-ALLOW and a would-be-BLOCK request are measured. The assertion is deliberately loose
// (CI runners are noisy and shared); the measured p50/p95/p99 are logged for the record. If this
// fails, the "sub-ms" latency Xtrom publishes is no longer true — fix the regression
// or the copy, never just the threshold.
const (
	latencyRuns    = 5000
	latencyP95Budg = time.Millisecond
)

func measure(t *testing.T, h http.HandlerFunc, probe func() *http.Request) (p50, p95, p99 time.Duration) {
	t.Helper()
	for i := 0; i < 200; i++ { // warm-up: JIT-free, but lets the allocator and caches settle
		serve(h, probe())
	}
	d := make([]time.Duration, latencyRuns)
	for i := range d {
		r := probe()
		start := time.Now()
		serve(h, r)
		d[i] = time.Since(start)
	}
	sort.Slice(d, func(a, b int) bool { return d[a] < d[b] })
	at := func(q float64) time.Duration { return d[int(q*float64(len(d)-1))] }
	return at(0.50), at(0.95), at(0.99)
}

func TestLatencyBudget_DeterministicPath(t *testing.T) {
	if testing.Short() {
		t.Skip("latency evidence runs in the full suite")
	}
	initMetrics()
	h := newAuthorizeHandler(staticDeps())
	for _, c := range []struct {
		name  string
		probe func() *http.Request
	}{{"allow", allowProbe}, {"block", blockProbe}} {
		p50, p95, p99 := measure(t, h, c.probe)
		t.Logf("authorize %s path: p50=%v p95=%v p99=%v (n=%d)", c.name, p50, p95, p99, latencyRuns)
		if p95 > latencyP95Budg {
			t.Errorf("%s path p95 %v exceeds the %v deterministic budget", c.name, p95, latencyP95Budg)
		}
	}
}

func BenchmarkAuthorize_AllowPath(b *testing.B) {
	initMetrics()
	h := newAuthorizeHandler(staticDeps())
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		serve(h, allowProbe())
	}
}
