package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildConfigDefaults(t *testing.T) {
	c := buildConfig("claude-code", "", "https://mcp.example/sse", "https://collect.xtrom.co")
	if c.GatewayURL != "http://localhost:8080" {
		t.Fatalf("expected default gateway, got %q", c.GatewayURL)
	}
	if c.Agent != "claude-code" || c.Upstream == "" || c.TelemetryURL == "" {
		t.Fatalf("config not populated: %+v", c)
	}
}

func TestMCPClientSnippetPointsAtGateway(t *testing.T) {
	c := buildConfig("cursor", "https://gw.demo.internal", "", "")
	snip := mcpClientSnippet(c)
	if !strings.Contains(snip, "https://gw.demo.internal/mcp") {
		t.Fatalf("snippet must point at gateway /mcp:\n%s", snip)
	}
	var parsed map[string]any // must be valid JSON
	if json.Unmarshal([]byte(snip), &parsed) != nil {
		t.Fatalf("snippet is not valid JSON:\n%s", snip)
	}
}
