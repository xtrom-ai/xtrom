package main

import (
	"encoding/json"
	"testing"
)

func TestForcedEgressHealthDegradedWhenEnforceUnverified(t *testing.T) {
	p := &forcedEgressPosture{state: "unknown", source: "test"}
	h := p.health(true)
	if h["status"] != "degraded" {
		t.Fatalf("want degraded, got %+v", h)
	}
	b, _ := json.Marshal(h["forced_egress"])
	if string(b) == "" || !json.Valid(b) {
		t.Fatalf("forced_egress must be JSON-serializable: %+v", h["forced_egress"])
	}
	st := p.status(true)
	if st.Reason != forcedEgressDegradedReason {
		t.Fatalf("reason = %q", st.Reason)
	}
}

func TestForcedEgressAttestationMarksVerified(t *testing.T) {
	p := &forcedEgressPosture{state: "unknown"}
	if err := p.applyReport([]byte(`{"forced_egress":"verified","canary":"example.com:443","timestamp":"2026-01-02T03:04:05Z"}`), "test"); err != nil {
		t.Fatalf("applyReport: %v", err)
	}
	if !p.verified() {
		t.Fatal("attestation must mark forced_egress verified")
	}
	st := p.status(true)
	if st.State != "verified" || st.Canary != "example.com:443" || st.VerifiedAt == "" {
		t.Fatalf("bad status: %+v", st)
	}
}
