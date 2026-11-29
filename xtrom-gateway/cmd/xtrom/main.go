// xtrom — onboarding CLI. `xtrom init` wires an agent to the gateway (MCP proxy or SDK)
// and configures telemetry to the control plane; `xtrom status` health-checks the gateway.
// Single static binary (ships alongside the gateway).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

type Config struct {
	Agent        string `json:"agent"`
	GatewayURL   string `json:"gateway_url"`
	Upstream     string `json:"mcp_upstream"`
	TelemetryURL string `json:"telemetry_url"`
}

func buildConfig(agent, gateway, upstream, telemetry string) Config {
	if gateway == "" {
		gateway = "http://localhost:8080"
	}
	return Config{Agent: agent, GatewayURL: gateway, Upstream: upstream, TelemetryURL: telemetry}
}

// mcpClientSnippet emits the MCP client config that points the agent at the gateway proxy,
// so all tool traffic is transparently enforced (zero further code changes).
func mcpClientSnippet(c Config) string {
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"xtrom": map[string]any{
				"url": c.GatewayURL + "/mcp",
			},
		},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return string(b)
}

func cmdInit() {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	agent := fs.String("agent", "claude-code", "agent to protect (claude-code|cursor|custom)")
	gateway := fs.String("gateway", "http://localhost:8080", "Xtrom gateway URL")
	upstream := fs.String("upstream", "", "MCP upstream server URL to protect")
	telemetry := fs.String("telemetry", "", "control-plane telemetry collector URL")
	_ = fs.Parse(os.Args[2:])

	c := buildConfig(*agent, *gateway, *upstream, *telemetry)
	dir := ".xtrom"
	_ = os.MkdirAll(dir, 0o700)
	b, _ := json.MarshalIndent(c, "", "  ")
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Printf("✓ wrote %s\n\n", path)
	fmt.Printf("Point %s at the Xtrom gateway (MCP client config):\n\n%s\n\n", c.Agent, mcpClientSnippet(c))
	fmt.Println("Then run the gateway:")
	tel := ""
	if c.TelemetryURL != "" {
		tel = fmt.Sprintf(" XTROM_TELEMETRY_URL=%s", c.TelemetryURL)
	}
	fmt.Printf("  XTROM_MCP_UPSTREAM=%s%s xtrom-gateway\n", c.Upstream, tel)
}

func cmdStatus() {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	gateway := fs.String("gateway", "http://localhost:8080", "Xtrom gateway URL")
	_ = fs.Parse(os.Args[2:])
	resp, err := http.Get(*gateway + "/healthz")
	if err != nil {
		fmt.Printf("✗ gateway unreachable at %s: %v\n", *gateway, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("✓ gateway %s → %s\n", *gateway, string(body))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: xtrom <init|status|mcp diff|version>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		cmdInit()
	case "status":
		cmdStatus()
	case "mcp":
		cmdMCP()
	case "version":
		fmt.Println("xtrom 0.1.0")
	default:
		fmt.Printf("unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}
