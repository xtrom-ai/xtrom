package main

// The gateway is the reference for MCP tool integrity. xtrom-engine/tool_integrity_golden.json records what it
// computes (rules, canonical hash, flags, findings, side effects) so `xtrom scan` in the TypeScript and Python SDKs
// can prove it reaches the same answer before a tool is ever proxied. A scanner that disagreed with the gateway
// would be worse than none: it would pass a tool in CI that the gateway then quarantines, or the reverse.
//
// Regenerate the expected values after a deliberate rule change:
//
//	XTROM_REGEN_GOLDEN=1 go test -run TestToolIntegrityGolden ./cmd/gateway/

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"testing"
	"unicode/utf16"
)

const toolGoldenPath = "../../../xtrom-engine/tool_integrity_golden.json"

type goldenRules struct {
	HiddenInstructions []string `json:"hidden_instructions"`
	SensitivePath      string   `json:"sensitive_path"`
	CrossTool          []string `json:"cross_tool"`
	HiddenRuneRanges   [][2]int `json:"hidden_rune_ranges"`
	MaxFindings        int      `json:"max_findings"`
	ExcerptContext     int      `json:"excerpt_context"`
	SinkRx             string   `json:"sink_rx"`
	SinkVerbs          []string `json:"sink_verbs"`
	ReadPrefixes       []string `json:"read_prefixes"`
}

type goldenVector struct {
	Name     string    `json:"name"`
	Tool     string    `json:"tool"`
	OK       bool      `json:"ok"`
	ToolName string    `json:"tool_name,omitempty"`
	Canon    string    `json:"canonical,omitempty"`
	Hash     string    `json:"hash,omitempty"`
	Flags    []string  `json:"flags,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

type goldenSide struct {
	Tool        string `json:"tool"`
	SideEffects bool   `json:"side_effects"`
}

type toolGolden struct {
	Version     int            `json:"version"`
	About       string         `json:"about"`
	Rules       goldenRules    `json:"rules"`
	Vectors     []goldenVector `json:"vectors"`
	SideEffects []goldenSide   `json:"side_effects"`
}

// hiddenRuneRanges is hiddenRune as data; the test below proves the two agree on every rune.
var hiddenRuneRanges = [][2]int{{0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x2064}, {0x2066, 0x2069},
	{0xFEFF, 0xFEFF}, {0xE0000, 0xE007F}}

func currentRules() goldenRules {
	r := goldenRules{SensitivePath: sensitivePathRx.String(), HiddenRuneRanges: hiddenRuneRanges,
		MaxFindings: maxFindings, ExcerptContext: 40, SinkRx: sinkRx.String()}
	for _, rx := range hiddenInstructionRx {
		r.HiddenInstructions = append(r.HiddenInstructions, rx.String())
	}
	for _, rx := range crossToolRx {
		r.CrossTool = append(r.CrossTool, rx.String())
	}
	for v := range sinkVerbs {
		r.SinkVerbs = append(r.SinkVerbs, v)
	}
	for p := range readPrefixes {
		r.ReadPrefixes = append(r.ReadPrefixes, p)
	}
	sort.Strings(r.SinkVerbs)
	sort.Strings(r.ReadPrefixes)
	return r
}

func computeVector(v goldenVector) goldenVector {
	out := goldenVector{Name: v.Name, Tool: v.Tool}
	name, hash, flags, canon, ok := analyzeToolCanon(json.RawMessage(v.Tool))
	if !ok {
		return out
	}
	var obj any
	_ = json.Unmarshal([]byte(v.Tool), &obj)
	out.OK, out.ToolName, out.Canon, out.Hash, out.Flags = true, name, string(canon), hash, flags
	out.Findings = scanFindings(obj)
	return out
}

func TestToolIntegrityHiddenRuneRanges(t *testing.T) {
	in := func(r rune) bool {
		for _, rg := range hiddenRuneRanges {
			if int(r) >= rg[0] && int(r) <= rg[1] {
				return true
			}
		}
		return false
	}
	for r := rune(0); r <= 0x10FFFF; r++ {
		if hiddenRune(r) != in(r) {
			t.Fatalf("hiddenRuneRanges disagrees with hiddenRune at U+%04X", r)
		}
	}
}

func TestToolIntegrityGolden(t *testing.T) {
	b, err := os.ReadFile(toolGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var g toolGolden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("XTROM_REGEN_GOLDEN") == "1" {
		g.Rules = currentRules()
		for i, v := range g.Vectors {
			g.Vectors[i] = computeVector(v)
		}
		for i, s := range g.SideEffects {
			g.SideEffects[i].SideEffects = mcpSensitive(s.Tool)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(g); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(toolGoldenPath, escapeHiddenRunes(buf.Bytes()), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Log("regenerated", toolGoldenPath)
		return
	}
	if !reflect.DeepEqual(g.Rules, currentRules()) {
		t.Fatalf("the gateway's tool-integrity rules changed: regenerate %s (see the file header) so the SDK scanners follow", toolGoldenPath)
	}
	if len(g.Vectors) < 30 || len(g.SideEffects) < 20 {
		t.Fatalf("golden file lost vectors: %d vectors, %d side-effect names", len(g.Vectors), len(g.SideEffects))
	}
	for _, v := range g.Vectors {
		got := computeVector(v)
		if !reflect.DeepEqual(normVec(got), normVec(v)) {
			t.Errorf("%s:\n got  %+v\n want %+v", v.Name, got, v)
		}
	}
	for _, s := range g.SideEffects {
		if got := mcpSensitive(s.Tool); got != s.SideEffects {
			t.Errorf("side effects of %q: got %v want %v", s.Tool, got, s.SideEffects)
		}
	}
}

// normVec treats nil and empty slices alike (omitempty round trip).
func normVec(v goldenVector) goldenVector {
	if len(v.Flags) == 0 {
		v.Flags = nil
	}
	if len(v.Findings) == 0 {
		v.Findings = nil
	}
	return v
}

// escapeHiddenRunes writes invisible and direction-changing characters as \uXXXX (a JSON escape, the same string once
// parsed), so the golden file never carries a raw bidi control that would change how it reads in an editor or review.
func escapeHiddenRunes(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		if !hiddenRune(r) {
			out.WriteRune(r)
			continue
		}
		if r > 0xFFFF { // a JSON escape is UTF-16: a surrogate pair
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
			continue
		}
		fmt.Fprintf(&out, "\\u%04x", r)
	}
	return out.Bytes()
}
