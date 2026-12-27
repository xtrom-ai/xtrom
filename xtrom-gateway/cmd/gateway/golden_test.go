package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGoldenVectorsAgainstTheRealDecision replays the shared golden vectors (xtrom-engine/fuzz_golden.json,
// computed by the Python reference) through the gateway's own decideWith. The fuzz adapter is a separate
// copy of this logic (a package main can't be imported), so without this test the gateway itself could
// drift from the other engines unnoticed.
func TestGoldenVectorsAgainstTheRealDecision(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "xtrom-engine", "fuzz_golden.json"))
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var doc struct {
		Policy struct {
			Capabilities   []string `json:"capabilities"`
			AllowlistHosts []string `json:"allowlist_hosts"`
			Env            string   `json:"env"`
		} `json:"policy"`
		Vectors []struct {
			Action string  `json:"action"`
			Risk   float64 `json:"risk"`
			Args   []struct {
				K       string   `json:"k"`
				V       string   `json:"v"`
				Trust   string   `json:"trust"`
				Secret  bool     `json:"secret"`
				Lineage string   `json:"lineage"`
				Links   []string `json:"links"`
			} `json:"args"`
			Tuning *struct {
				ContentStepup bool              `json:"untrusted_content_stepup"`
				Known         []string          `json:"known_destinations"`
				Threshold     float64           `json:"transfer_stepup_threshold"`
				Destructive   []string          `json:"destructive_actions"`
				Financial     []string          `json:"financial_actions"`
				AmountArgs    []string          `json:"amount_args"`
				Currency      string            `json:"threshold_currency"`
				PIIEgress     map[string]string `json:"pii_egress"`
				Reads         bool              `json:"allowlisted_reads"`
				Fetch         []string          `json:"fetch_actions"`
			} `json:"tuning"`
			Expected string `json:"expected_verdict"`
			Note     string `json:"note"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse golden vectors: %v", err)
	}
	caps, allow := map[string]bool{}, map[string]bool{}
	for _, c := range doc.Policy.Capabilities {
		caps[c] = true
	}
	for _, h := range doc.Policy.AllowlistHosts {
		allow[h] = true
	}
	// The fixed fuzz policy's sensitivities (xtrom.cli_fuzz._fixed_policy); ghost_action is left unset so
	// it takes the fail-closed unknown-action default.
	sensOv := map[string]int{"read_file": 0, "list_dir": 0, "remember": 0, "http_post": 1, "custom_write": 1,
		"send_email": 2, "wire_transfer": 2, "rds_delete": 2}
	if len(doc.Vectors) < 30 {
		t.Fatalf("expected at least 30 golden vectors, got %d", len(doc.Vectors))
	}
	payments := 0
	for i, v := range doc.Vectors {
		args := map[string]Arg{}
		for _, a := range v.Args {
			args[a.K] = Arg{Trust: a.Trust, Secret: a.Secret, Value: a.V, Lineage: a.Lineage, Links: a.Links}
		}
		tun := tuning{}
		if v.Tuning != nil {
			tun.contentStepup, tun.known = v.Tuning.ContentStepup, map[string]bool{}
			for _, k := range v.Tuning.Known {
				tun.known[k] = true
			}
			tun.transferThreshold, tun.destructive = v.Tuning.Threshold, map[string]bool{}
			for _, a := range v.Tuning.Destructive {
				tun.destructive[a] = true
			}
			tun.financial = map[string]bool{}
			for _, a := range v.Tuning.Financial {
				tun.financial[a] = true
			}
			tun.amountArgs = map[string]bool{}
			for _, a := range v.Tuning.AmountArgs {
				tun.amountArgs[strings.ToLower(a)] = true
			}
			tun.thresholdCurrency = v.Tuning.Currency
			tun.piiEgress = v.Tuning.PIIEgress
			tun.allowlistedReads, tun.fetch = v.Tuning.Reads, map[string]bool{}
			for _, a := range v.Tuning.Fetch {
				tun.fetch[a] = true
			}
		}
		got := decideTuned(Req{Identity: "golden", Action: v.Action, Args: args, Risk: v.Risk},
			caps, allow, doc.Policy.Env, sensOv, tun).Verdict
		if got != v.Expected {
			t.Errorf("vector %d (%s): gateway=%s expected=%s | %s", i, v.Action, got, v.Expected, v.Note)
		}
		// The MCP proxy applies the money rule too: the same verdict for a payment whose arguments are the user's.
		clean := true
		for _, a := range args {
			clean = clean && a.Trust == "TRUSTED" && !a.Secret
		}
		if clean && tun.isFinancial(v.Action) {
			payments++
			if m := decideMCPTuned(v.Action, args, allow, v.Risk, false, mcpPolicy{tun: tun, env: doc.Policy.Env}).Verdict; m != v.Expected {
				t.Errorf("vector %d (%s) over MCP: got %s expected=%s | %s", i, v.Action, m, v.Expected, v.Note)
			}
		}
	}
	if payments < 40 {
		t.Errorf("expected at least 40 payments decided over MCP too, got %d", payments)
	}
}

// TestBuiltinActionTablesMatchTheOtherEngines compares the gateway's built-in tables with
// xtrom-engine/builtin_actions.json, which gen_golden.py writes from the Python reference; the Rust
// bundle loader and the TypeScript SDK check the same file, so all four classify tools identically.
func TestBuiltinActionTablesMatchTheOtherEngines(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "xtrom-engine", "builtin_actions.json"))
	if err != nil {
		t.Fatalf("read builtin_actions.json: %v", err)
	}
	var want struct {
		Sensitivity map[string]int `json:"sensitivity"`
		Egress      []string       `json:"egress"`
		Destructive []string       `json:"destructive"`
		Sinks       []string       `json:"sinks"`
		WriteVerbs  []string       `json:"write_verbs"`
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	same := func(name string, got map[string]bool, list []string) {
		if len(got) != len(list) {
			t.Errorf("%s: gateway has %d, shared table %d", name, len(got), len(list))
		}
		for _, a := range list {
			if !got[a] {
				t.Errorf("%s: gateway is missing %s", name, a)
			}
		}
	}
	same("egress", egress, want.Egress)
	same("destructive", destructive, want.Destructive)
	same("sinks", sinks, want.Sinks)
	same("write_verbs", writeVerbs, want.WriteVerbs)
	if len(sensitivity) != len(want.Sensitivity) {
		t.Errorf("sensitivity: gateway has %d, shared table %d", len(sensitivity), len(want.Sensitivity))
	}
	for a, lvl := range want.Sensitivity {
		if got, ok := sensitivity[a]; !ok || got != lvl {
			t.Errorf("sensitivity[%s] = %d (present %v), want %d", a, got, ok, lvl)
		}
	}
}
