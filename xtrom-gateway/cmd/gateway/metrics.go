// Prometheus /metrics endpoint (scrape only; no OTLP, no traces yet).
//
// A CISO buying a security control asks two questions before signing: "Can I
// see it working?" and "Will I know when it stops?". Every enterprise
// monitoring stack already speaks Prometheus text format; giving them a
// scrape target closes both questions in the language they already use.
//
// Scope-cut on purpose (kept out of this file until a paying customer asks):
//   - No OTLP push, no OpenTelemetry SDK — Prometheus scrape covers 99% of
//     the buyer conversation and adds zero deps.
//   - No traces — every /v1/authorize decision is already stamped with an id,
//     ts, and reason_code; a trace layer duplicates that at 10x the cost.
//   - No dashboard JSON — Grafana ships with recording rules for the four
//     standard metric families we expose; a bundled dashboard rots faster
//     than the code and lies to whoever's on-call.
//
// This package is a hand-rolled, zero-dependency implementation of the small
// subset of Prometheus we actually need — Counter and Histogram plus a
// text-format exposition. Adding client_golang would be this repo's first
// third-party Go dep; the calculus doesn't pay off for four counters and a
// histogram. If we ever expose ~30 metrics or need summaries, revisit.
package main

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A Counter is a monotonically-increasing float64. We use int64 atomics
// internally because every counter we emit is an integer event count (no
// fractional adds), and atomics are the cheapest correct primitive on the
// hot path.
type Counter struct {
	name   string
	help   string
	labels [][2]string // constant label pairs {key, value}
	value  atomic.Int64
}

func (c *Counter) Inc() { c.value.Add(1) }

type Gauge struct {
	name   string
	help   string
	labels [][2]string
	value  atomic.Int64
}

func (g *Gauge) Set(v int64) { g.value.Store(v) }

// Histogram accumulates observations into fixed buckets. Buckets must be
// sorted ascending. Rendered with the classic Prometheus `_bucket`, `_sum`,
// `_count` triplet plus an implicit `+Inf` bucket.
type Histogram struct {
	name    string
	help    string
	labels  [][2]string
	buckets []float64      // upper bounds, sorted asc
	counts  []atomic.Int64 // len(buckets)+1 (last is +Inf)
	sum     atomic.Uint64  // as bits of float64 — CAS loop on update
	count   atomic.Int64
}

func (h *Histogram) Observe(v float64) {
	// Find first bucket ≥ v (buckets sorted asc).
	i := sort.SearchFloat64s(h.buckets, v)
	// Every bucket at index ≥ i receives the observation (Prometheus histograms
	// are cumulative). +Inf lives at index len(buckets).
	for j := i; j <= len(h.buckets); j++ {
		h.counts[j].Add(1)
	}
	h.count.Add(1)
	// Atomic float64 add via CAS-on-bits.
	for {
		old := h.sum.Load()
		next := float64FromBits(old) + v
		if h.sum.CompareAndSwap(old, float64ToBits(next)) {
			return
		}
	}
}

// Registry is a naive collector — no fancy dedup, no distributed collectors.
// Add() during init; Write() during scrape. Locking is coarse-grained on
// registration only; the hot path (Inc/Observe) is lock-free.
type Registry struct {
	mu         sync.Mutex
	counters   []*Counter
	gauges     []*Gauge
	histograms []*Histogram
}

var metrics = &Registry{}

func (r *Registry) NewCounter(name, help string, labelKV ...string) *Counter {
	c := &Counter{name: name, help: help, labels: pairs(labelKV)}
	r.mu.Lock()
	r.counters = append(r.counters, c)
	r.mu.Unlock()
	return c
}

func (r *Registry) NewGauge(name, help string, labelKV ...string) *Gauge {
	g := &Gauge{name: name, help: help, labels: pairs(labelKV)}
	r.mu.Lock()
	r.gauges = append(r.gauges, g)
	r.mu.Unlock()
	return g
}

func (r *Registry) NewHistogram(name, help string, buckets []float64, labelKV ...string) *Histogram {
	if !sort.Float64sAreSorted(buckets) {
		panic("metrics: histogram buckets must be sorted ascending")
	}
	h := &Histogram{
		name: name, help: help, labels: pairs(labelKV),
		buckets: append([]float64(nil), buckets...),
		counts:  make([]atomic.Int64, len(buckets)+1),
	}
	r.mu.Lock()
	r.histograms = append(r.histograms, h)
	r.mu.Unlock()
	return h
}

// Write emits every registered metric in Prometheus text-format 0.0.4.
// Deterministic order for scrape-stable output.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	counters := append([]*Counter(nil), r.counters...)
	gauges := append([]*Gauge(nil), r.gauges...)
	hists := append([]*Histogram(nil), r.histograms...)
	r.mu.Unlock()

	// Group counters by metric name (multiple label-sets share HELP/TYPE).
	byName := map[string][]*Counter{}
	var order []string
	for _, c := range counters {
		if _, seen := byName[c.name]; !seen {
			order = append(order, c.name)
		}
		byName[c.name] = append(byName[c.name], c)
	}
	sort.Strings(order)
	for _, n := range order {
		group := byName[n]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", n, group[0].help, n)
		for _, c := range group {
			fmt.Fprintf(w, "%s%s %d\n", n, renderLabels(c.labels), c.value.Load())
		}
	}

	byGauge := map[string][]*Gauge{}
	order = nil
	for _, g := range gauges {
		if _, seen := byGauge[g.name]; !seen {
			order = append(order, g.name)
		}
		byGauge[g.name] = append(byGauge[g.name], g)
	}
	sort.Strings(order)
	for _, n := range order {
		group := byGauge[n]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", n, group[0].help, n)
		for _, g := range group {
			fmt.Fprintf(w, "%s%s %d\n", n, renderLabels(g.labels), g.value.Load())
		}
	}

	// Histograms are single-instance per name in our use.
	sort.Slice(hists, func(i, j int) bool { return hists[i].name < hists[j].name })
	for _, h := range hists {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", h.name, h.help, h.name)
		base := h.labels
		for i, b := range h.buckets {
			l := append([][2]string(nil), base...)
			l = append(l, [2]string{"le", formatFloat(b)})
			fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, renderLabels(l), h.counts[i].Load())
		}
		l := append([][2]string(nil), base...)
		l = append(l, [2]string{"le", "+Inf"})
		fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, renderLabels(l), h.counts[len(h.buckets)].Load())
		fmt.Fprintf(w, "%s_sum%s %s\n", h.name, renderLabels(base), formatFloat(float64FromBits(h.sum.Load())))
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, renderLabels(base), h.count.Load())
	}
}

func pairs(kv []string) [][2]string {
	if len(kv)%2 != 0 {
		panic("metrics: label key/value pairs must be even")
	}
	out := make([][2]string, 0, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		out = append(out, [2]string{kv[i], kv[i+1]})
	}
	// Sort for stable rendering (Prometheus doesn't care but scrapes do dedup on the whole line).
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

func renderLabels(l [][2]string) string {
	if len(l) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, kv := range l {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[0])
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(kv[1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func escapeLabelValue(v string) string {
	// Prom text format: \ and " must be escaped; newlines too.
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return replacer.Replace(v)
}

func formatFloat(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// Small helpers so the hot path can `atomic.Uint64 <-> float64` without
// juggling math.Float64bits at every call-site.
func float64FromBits(b uint64) float64 { return math.Float64frombits(b) }
func float64ToBits(f float64) uint64   { return math.Float64bits(f) }

// ── Metric instances used by the gateway. Registered lazily on first init. ──

var (
	metricInitOnce        sync.Once
	authzTotal            map[string]*Counter // verdict → counter
	authzDuration         *Histogram
	rateLimitTotal        *Counter
	killSwitchAllow       *Counter
	killSwitchExpired     *Counter
	failClosedTotal       *Counter
	inboundRejected       *Counter
	idpRejected           *Counter
	identityMismatch      *Counter
	taintSessionEvictions *Counter
	taintScanLimit        *Counter
	sessionStoreErrors    *Counter
	policyRefreshTotal    map[string]*Counter // outcome → counter (ok|err)
	forcedEgressVerified  *Gauge
)

func initMetrics() {
	metricInitOnce.Do(func() {
		authzTotal = map[string]*Counter{
			"ALLOW":   metrics.NewCounter("xtrom_authorize_total", "Total authorization decisions by verdict.", "verdict", "ALLOW"),
			"STEP_UP": metrics.NewCounter("xtrom_authorize_total", "Total authorization decisions by verdict.", "verdict", "STEP_UP"),
			"BLOCK":   metrics.NewCounter("xtrom_authorize_total", "Total authorization decisions by verdict.", "verdict", "BLOCK"),
		}
		authzDuration = metrics.NewHistogram(
			"xtrom_authorize_duration_seconds",
			"Wall-clock latency of /v1/authorize handler.",
			[]float64{0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
		)
		rateLimitTotal = metrics.NewCounter("xtrom_rate_limit_rejections_total",
			"Requests rejected by the per-identity or per-tenant token-bucket limiter.")
		killSwitchAllow = metrics.NewCounter("xtrom_kill_switch_bypass_total",
			"Requests short-circuited to ALLOW because the tenant kill-switch is off.")
		killSwitchExpired = metrics.NewCounter("xtrom_kill_switch_expired_total",
			"Kill-switch settings ignored because enforcement_kill_expires_at had passed.")
		forcedEgressVerified = metrics.NewGauge("xtrom_forced_egress_verified",
			"Forced-egress posture: 1 when verified, 0 when unverified or unknown.")
		taintSessionEvictions = metrics.NewCounter("xtrom_mcp_taint_session_evictions_total",
			"MCP sessions whose taint index was evicted because the session cap was reached.")
		taintScanLimit = metrics.NewCounter("xtrom_taint_scan_limit_total",
			"Arguments counted as copied from tool output because exact matching hit its cap (a result built to be costly).")
		sessionStoreErrors = metrics.NewCounter("xtrom_session_store_errors_total",
			"Shared session store errors (each fails the affected session closed; the task reports not ready).")
		failClosedTotal = metrics.NewCounter("xtrom_fail_closed_total",
			"Requests blocked because the policy cache went stale past max_stale.")
		inboundRejected = metrics.NewCounter("xtrom_inbound_auth_rejections_total",
			"Requests refused because they carried no valid inbound token (XTROM_INBOUND_TOKENS_FILE).")
		idpRejected = metrics.NewCounter("xtrom_inbound_idp_rejections_total",
			"Identity-provider access tokens refused (issuer, audience, signature, lifetime, unlinked client).")
		identityMismatch = metrics.NewCounter("xtrom_identity_mismatch_total",
			"Requests refused because the body named a different agent than the request's inbound token.")
		policyRefreshTotal = map[string]*Counter{
			"ok":            metrics.NewCounter("xtrom_policy_cache_refresh_total", "Policy cache refresh outcomes.", "outcome", "ok"),
			"err":           metrics.NewCounter("xtrom_policy_cache_refresh_total", "Policy cache refresh outcomes.", "outcome", "err"),
			"bad_signature": metrics.NewCounter("xtrom_policy_cache_refresh_total", "Policy cache refresh outcomes.", "outcome", "bad_signature"),
		}
	})
}

// recordAuthorize is called from the /v1/authorize handler after every
// terminal decision. Cheap enough (three atomic adds worst case) that
// wrapping it in `if metricsEnabled` isn't worth the readability cost.
func recordAuthorize(verdict string, start time.Time) {
	if c, ok := authzTotal[verdict]; ok {
		c.Inc()
	}
	el := time.Since(start)
	authzDuration.Observe(el.Seconds())
	heartbeat.observe(el)
}
