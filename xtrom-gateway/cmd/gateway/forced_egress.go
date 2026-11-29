package main

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

const forcedEgressDegradedReason = "enforce mode without verified forced egress: bypass possible"

type forcedEgressStatus struct {
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	Source     string `json:"source,omitempty"`
	VerifiedAt string `json:"verified_at,omitempty"`
	Canary     string `json:"canary,omitempty"`
}

type forcedEgressPosture struct {
	mu     sync.RWMutex
	state  string
	reason string
	source string
	when   time.Time
	canary string
}

func newForcedEgressPosture() *forcedEgressPosture {
	p := &forcedEgressPosture{state: normalizeForcedEgress(os.Getenv("XTROM_FORCED_EGRESS")),
		source: "env", canary: getenv("XTROM_EGRESS_CANARY", "example.com:443")}
	if p.state == "" {
		p.state = "unknown"
	}
	if file := strings.TrimSpace(os.Getenv("XTROM_FORCED_EGRESS_ATTESTATION_FILE")); file != "" {
		// #nosec G304 G703 -- the path is the gateway's OWN operator-set config env var, not
		// attacker/request input; whoever sets it already controls this process and filesystem.
		if b, err := os.ReadFile(file); err == nil {
			_ = p.applyReport(b, "file:"+file)
		} else {
			p.reason = "attestation file unreadable: " + err.Error()
		}
	}
	if p.state == "verified" && p.when.IsZero() {
		p.when = time.Now().UTC()
	}
	return p
}

func normalizeForcedEgress(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "unverified", "unknown":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func (p *forcedEgressPosture) applyReport(body []byte, source string) error {
	var r struct {
		ForcedEgress string `json:"forced_egress"`
		State        string `json:"state"`
		Verified     *bool  `json:"verified"`
		Reason       string `json:"reason"`
		Canary       string `json:"canary"`
		Timestamp    string `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	state := normalizeForcedEgress(r.ForcedEgress)
	if state == "" {
		state = normalizeForcedEgress(r.State)
	}
	if state == "" && r.Verified != nil {
		if *r.Verified {
			state = "verified"
		} else {
			state = "unverified"
		}
	}
	if state == "" {
		state = "unknown"
	}
	when := time.Now().UTC()
	if r.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339, r.Timestamp); err == nil {
			when = t.UTC()
		}
	}
	p.mu.Lock()
	p.state, p.reason, p.source, p.when = state, r.Reason, source, when
	if r.Canary != "" {
		p.canary = r.Canary
	}
	p.mu.Unlock()
	return nil
}

func (p *forcedEgressPosture) verified() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state == "verified"
}

func (p *forcedEgressPosture) status(enforce bool) forcedEgressStatus {
	if p == nil {
		p = &forcedEgressPosture{state: "unknown"}
	}
	p.mu.RLock()
	out := forcedEgressStatus{State: p.state, Reason: p.reason, Source: p.source, Canary: p.canary}
	if !p.when.IsZero() {
		out.VerifiedAt = p.when.UTC().Format(time.RFC3339)
	}
	p.mu.RUnlock()
	if enforce && out.State != "verified" {
		out.Reason = forcedEgressDegradedReason
	}
	return out
}

func (p *forcedEgressPosture) health(enforce bool) map[string]any {
	st := p.status(enforce)
	status := "ok"
	if enforce && st.State != "verified" {
		status = "degraded"
	}
	return map[string]any{"status": status, "forced_egress": st}
}

func (p *forcedEgressPosture) logIfDegraded(enforce bool) {
	st := p.status(enforce)
	if enforce && st.State != "verified" {
		log.Printf("WARN forced_egress=%s: %s", st.State, st.Reason)
	}
}
