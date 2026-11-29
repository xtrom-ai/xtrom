// `xtrom mcp diff` — review a quarantined MCP tool before approving it in the console.
//
// Fetches GET /v1/admin/mcp-tools?name=… from the gateway that observed the tool (definitions never
// leave the customer network; the control plane only has hashes) and prints the pinned → current
// definition as a line diff plus every flagged span. Auth: XTROM_ADMIN_TOKEN (same value as the gateway).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type toolReview struct {
	Name       string          `json:"name"`
	Server     string          `json:"server"`
	Status     string          `json:"status"`
	Code       string          `json:"reason_code"`
	Reason     string          `json:"reason"`
	PinnedHash string          `json:"pinned_hash"`
	Hash       string          `json:"current_hash"`
	Flags      []string        `json:"flags"`
	Pinned     json.RawMessage `json:"pinned_definition"`
	Current    json.RawMessage `json:"current_definition"`
	Findings   []struct {
		Flag    string `json:"flag"`
		Field   string `json:"field"`
		Excerpt string `json:"excerpt"`
	} `json:"findings"`
}

func fetchReview(gateway, token, name string, client *http.Client) (toolReview, error) {
	u := strings.TrimRight(gateway, "/") + "/v1/admin/mcp-tools?name=" + url.QueryEscape(name)
	req, err := http.NewRequest(http.MethodGet, u, nil) // #nosec G704 -- CLI: the operator chooses the gateway URL
	if err != nil {
		return toolReview{}, err
	}
	req.Header.Set("authorization", "Bearer "+token)
	req.Header.Set("x-xtrom-api-version", "1") // control-plane API version handshake
	resp, err := client.Do(req)                // #nosec G704 -- CLI: the operator chooses the gateway URL
	if err != nil {
		return toolReview{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return toolReview{}, errors.New("unauthorized — XTROM_ADMIN_TOKEN must match the gateway's")
	case http.StatusNotFound:
		return toolReview{}, fmt.Errorf("tool %q not observed by this gateway (or XTROM_ADMIN_TOKEN is not set on it)", name)
	default:
		return toolReview{}, fmt.Errorf("gateway returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var body struct {
		Tools []toolReview `json:"tools"`
	}
	if err := json.Unmarshal(b, &body); err != nil || len(body.Tools) == 0 {
		return toolReview{}, errors.New("unexpected response from gateway")
	}
	return body.Tools[0], nil
}

func prettyLines(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		return strings.Split(string(raw), "\n")
	}
	return strings.Split(buf.String(), "\n")
}

// lineDiff is a minimal LCS line diff (definitions are small and bounded at 64KB by the gateway).
func lineDiff(a, b []string) []string {
	n, m := len(a), len(b)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			out = append(out, "  "+a[i])
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "- "+a[i])
			i++
		default:
			out = append(out, "+ "+b[j])
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, "- "+a[i])
	}
	for ; j < m; j++ {
		out = append(out, "+ "+b[j])
	}
	return out
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "—"
	}
	return h
}

func renderReview(r toolReview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tool %s on %s — %s", r.Name, r.Server, r.Status)
	if r.Code != "" {
		fmt.Fprintf(&b, " (%s)", r.Code)
	}
	fmt.Fprintf(&b, "\npinned %s → current %s\n", short(r.PinnedHash), short(r.Hash))
	if r.Reason != "" {
		fmt.Fprintf(&b, "reason: %s\n", r.Reason)
	}
	pinned, current := prettyLines(r.Pinned), prettyLines(r.Current)
	b.WriteString("\n")
	switch {
	case current == nil:
		b.WriteString("(current definition exceeds the gateway's review cap — compare hashes only)\n")
	case pinned == nil && r.PinnedHash != "" && r.PinnedHash != r.Hash:
		b.WriteString("(pinned definition was not observed by this gateway — showing current only)\n")
		for _, l := range current {
			b.WriteString("+ " + l + "\n")
		}
	case pinned == nil || r.PinnedHash == r.Hash:
		for _, l := range current {
			b.WriteString("  " + l + "\n")
		}
	default:
		for _, l := range lineDiff(pinned, current) {
			b.WriteString(l + "\n")
		}
	}
	if len(r.Findings) > 0 {
		b.WriteString("\nflagged:\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", f.Flag, f.Field, f.Excerpt)
		}
	}
	if r.Status == "quarantined" && r.Code != "tool.duplicate_name" {
		b.WriteString("\nIf this change is expected, approve it in the console (Enforcement → MCP tools).\n")
	}
	return b.String()
}

func cmdMCP() {
	if len(os.Args) < 3 || os.Args[2] != "diff" {
		fmt.Println("usage: xtrom mcp diff --name TOOL [--gateway URL]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("mcp diff", flag.ExitOnError)
	defGW := os.Getenv("XTROM_GATEWAY_URL")
	if defGW == "" {
		defGW = "http://localhost:8080"
	}
	gateway := fs.String("gateway", defGW, "Xtrom gateway URL (the one running the MCP proxy; default $XTROM_GATEWAY_URL)")
	name := fs.String("name", "", "tool name to review")
	_ = fs.Parse(os.Args[3:])
	token := os.Getenv("XTROM_ADMIN_TOKEN")
	if *name == "" || token == "" {
		fmt.Fprintln(os.Stderr, "error: --name and XTROM_ADMIN_TOKEN are required")
		os.Exit(2)
	}
	r, err := fetchReview(*gateway, token, *name, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗", err)
		os.Exit(1)
	}
	fmt.Print(renderReview(r))
}
