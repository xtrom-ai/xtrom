// Mediator heartbeat — "is enforcement actually running?"
//
// Every interval (XTROM_HEARTBEAT_SECONDS, default 60) the gateway reports liveness to the control
// plane even with zero traffic, plus the window's verdict counts, decision-latency percentiles, the
// identities it mediated, its policy version and dropped-telemetry count. The control plane stamps
// its own receive time, so a silent or wedged gateway shows up as stale/offline — an absence of
// decisions is no longer indistinguishable from an absence of enforcement.
// The same loop pulls durable MCP tool pins (GET /v1/mcp-tool-pins) when the MCP proxy is enabled.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// gatewayVersion is stamped at build time (-ldflags "-X main.gatewayVersion=1.2.3"); the Dockerfile takes it as the
// VERSION build argument. The control plane reads it from heartbeats to tell an operator which enforcement points are
// too old to obey a stop or apply a policy setting, and treats 0.0.0-… as a development build it never calls old, so
// a released image must never carry it (publish.yml refuses one that does).
var gatewayVersion = "0.0.0-dev"

// apiVersion is the control-plane API version this gateway speaks (X-Xtrom-API-Version on every
// control-plane call); the control plane refuses versions it does not support.
const apiVersion = "1"

// pinStateHeader tells the control plane this gateway enforces each pin's `state` (approved or provisional).
const pinStateHeader = "x-xtrom-pin-state"

const (
	hbLatencyRing  = 4096
	hbMaxIdentity  = 200
	hbInvResend    = 10 // re-send the tool inventory every N beats (self-heals a dropped POST)
	hbMinInterval  = 10
	hbMaxInterval  = 3600
	hbDefaultEvery = 60
)

type hbStats struct {
	mu                   sync.Mutex
	allow, stepUp, block int64
	lat                  []int64 // microseconds, ring
	next                 int
	ids                  map[string]struct{}
	idsTruncated         bool
}

var heartbeat = newHBStats()

func newHBStats() *hbStats { return &hbStats{ids: map[string]struct{}{}} }

// Emit makes hbStats a telemetry Sink: every audited decision is counted exactly once.
func (h *hbStats) Emit(d Decision) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch d.Verdict {
	case "ALLOW":
		h.allow++
	case "STEP_UP":
		h.stepUp++
	case "BLOCK":
		h.block++
	}
	// MCP-proxy identities are client session ids, not agent identities — they would flood the set
	// and never match an enrolled agent, so the control plane would report everyone else "silent".
	if d.Identity == "" || d.Mediator == "mcp-proxy" {
		return
	}
	if _, ok := h.ids[d.Identity]; ok {
		return
	}
	if len(h.ids) < hbMaxIdentity {
		h.ids[d.Identity] = struct{}{}
	} else {
		h.idsTruncated = true
	}
}

func (h *hbStats) observe(d time.Duration) {
	us := d.Microseconds()
	if us < 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.lat) < hbLatencyRing {
		h.lat = append(h.lat, us)
		return
	}
	h.lat[h.next] = us
	h.next = (h.next + 1) % hbLatencyRing
}

func pct(sorted []int64, p float64) int64 {
	k := int(p/100*float64(len(sorted)-1) + 0.5)
	if k < 0 {
		k = 0
	}
	if k >= len(sorted) {
		k = len(sorted) - 1
	}
	return sorted[k]
}

// snapshot returns the window's heartbeat fields and resets the window.
func (h *hbStats) snapshot() map[string]any {
	h.mu.Lock()
	counts := map[string]any{"allow": h.allow, "step_up": h.stepUp, "block": h.block}
	lat := append([]int64(nil), h.lat...)
	ids := make([]string, 0, len(h.ids))
	for id := range h.ids {
		ids = append(ids, id)
	}
	truncated := h.idsTruncated
	h.allow, h.stepUp, h.block, h.lat, h.next, h.ids, h.idsTruncated = 0, 0, 0, nil, 0, map[string]struct{}{}, false
	h.mu.Unlock()
	sort.Strings(ids)
	out := map[string]any{"counts": counts}
	if len(ids) > 0 {
		out["identities"] = ids
	}
	if truncated {
		out["identities_truncated"] = true // the control plane must not infer "silent" from this list
	}
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		out["latency_us"] = map[string]any{"p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99)}
	}
	return out
}

var (
	instanceSafeRx = regexp.MustCompile(`[^A-Za-z0-9._:-]`)
	instanceIDRx   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`) // the control plane's allowlist
)

// newInstanceID prefers XTROM_INSTANCE_ID (the Helm chart sets the pod name), so a container
// restart inside the same pod keeps one identity instead of leaving an "offline" ghost behind.
func newInstanceID() string {
	if v := os.Getenv("XTROM_INSTANCE_ID"); instanceIDRx.MatchString(v) {
		return v
	}
	host, _ := os.Hostname()
	host = instanceSafeRx.ReplaceAllString(host, "-")
	if len(host) > 48 {
		host = host[:48]
	}
	if host == "" {
		host = "gw"
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return host + "-" + hex.EncodeToString(b)
}

type dataPlaneLoop struct {
	sink      *IngestSink
	cpURL     string
	token     string
	every     time.Duration
	instance  string
	mode      func() string
	stopped   func() bool // every agent is stopped: how the console sees the stop arrive
	policyVer func() string
	// policyState reports last-known-good operation: state ("" | "offline" | "expired") and until when.
	policyState func() (string, time.Time)
	// policyAgent names whose bundle policyVer reports, so the control plane can attest the
	// point runs the PUBLISHED revision (not merely that points agree with each other).
	policyAgent string
	tools       *ToolIntegrity
	forced      *forcedEgressPosture
	inboundAuth string // "token" or "off": whether callers authenticate (design/GATEWAY-INBOUND-AUTH.md)
	heldView    string // where approvers open a held call's values (held.go): "" when not served
	client      *http.Client
	beats       int
	dropped     int64 // cumulative sink drops at the previous beat
}

func (l *dataPlaneLoop) beat() {
	l.beatWithStatus("")
}

func (l *dataPlaneLoop) beatWithStatus(status string) {
	ev := heartbeat.snapshot()
	ev["kind"] = "heartbeat"
	ev["mediator"] = "gateway"
	ev["mediator_version"] = gatewayVersion
	ev["instance_id"] = l.instance
	ev["interval_s"] = int(l.every / time.Second)
	ev["ts"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	total := l.sink.Dropped()
	ev["dropped"] = total - l.dropped // per interval, like every other heartbeat counter
	l.dropped = total
	ev["stream"], ev["last_seq"], ev["dropped_total"] = l.sink.Stream(), l.sink.LastSeq(), total
	if l.mode != nil {
		mode := l.mode()
		ev["mode"] = mode
		if l.forced != nil {
			ev["forced_egress"] = l.forced.status(mode == "enforce")
		}
	}
	if l.stopped != nil && l.stopped() {
		ev["agents_stopped"] = true
	}
	if l.inboundAuth != "" {
		ev["inbound_auth"] = l.inboundAuth
	}
	if l.heldView != "" {
		ev["held_view_url"] = l.heldView
	}
	if l.policyState != nil {
		if s, until := l.policyState(); s != "" {
			ev["policy_offline"] = s
			ev["policy_offline_until"] = until.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	if l.policyVer != nil {
		if v := l.policyVer(); v != "" {
			ev["policy_version"] = v
			if l.policyAgent != "" {
				ev["policy_agent"] = l.policyAgent
			}
		}
	}
	if status == "stopping" || status == "stopped" {
		ev["status"] = status
	}
	l.sink.EmitEvent(ev)
	l.beats++
	if l.tools != nil && l.beats%hbInvResend == 0 {
		l.tools.ResendInventory()
	}
}

// stopBeat queues the final heartbeat behind every decision already queued and flushes them
// together, so the control plane sees the last decisions and then "stopped" — not a silence.
func (l *dataPlaneLoop) stopBeat(status string, timeout time.Duration) bool {
	l.beatWithStatus(status)
	return l.sink.Flush(timeout)
}

func (l *dataPlaneLoop) pullPins() {
	if l.tools == nil {
		return
	}
	u := strings.TrimRight(l.cpURL, "/") + "/v1/mcp-tool-pins?server=" + url.QueryEscape(l.tools.server)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return
	}
	req.Header.Set("authorization", "Bearer "+l.token)
	req.Header.Set("x-xtrom-api-version", apiVersion)
	// This gateway holds tools whose pin is provisional. The control plane keeps, as approved once, the tools this
	// server already had before the first such pull (unchanged, unflagged), so upgrading doesn't start holding them.
	req.Header.Set(pinStateHeader, "1")
	resp, err := l.client.Do(req)
	if err != nil {
		return // keep the last known pins; local trust-on-first-use still enforces
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return
	}
	b, err := readCPBody(resp)
	if err != nil {
		return
	}
	var body struct {
		Pins []remotePin `json:"pins"`
	}
	if json.Unmarshal(b, &body) == nil {
		l.tools.ApplyRemotePins(body.Pins)
	}
}

func (l *dataPlaneLoop) run() {
	l.pullPins()
	l.beat()
	t := time.NewTicker(l.every)
	defer t.Stop()
	for range t.C {
		l.pullPins()
		l.beat()
	}
}

func heartbeatInterval() time.Duration {
	s := atoiOr(getenv("XTROM_HEARTBEAT_SECONDS", ""), hbDefaultEvery)
	if s < hbMinInterval || s > hbMaxInterval {
		s = hbDefaultEvery
	}
	return time.Duration(s) * time.Second
}
