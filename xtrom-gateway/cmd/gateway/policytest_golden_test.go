package main

// The gateway is the reference for `xtrom test`. xtrom-engine/policy_test_golden.json holds policies, the tools an
// agent has, the attack calls the SDKs generate from them (plus edge cases), and the verdict this gateway gives each
// call on its MCP path. The TypeScript and Python SDKs must generate the same calls and reach the same verdicts: a
// policy test that said "held" where the gateway lets the call run would be worse than no test.
//
// Regenerate the expected verdicts after a deliberate rule change:
//
//	XTROM_REGEN_GOLDEN=1 go test -run TestPolicyTestGolden ./cmd/gateway/

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
)

const policyTestGoldenPath = "../../../xtrom-engine/policy_test_golden.json"

type ptArg struct {
	Value   any      `json:"value"`
	Trust   string   `json:"trust"`
	Lineage string   `json:"lineage,omitempty"`
	Links   []string `json:"links,omitempty"`
}

type ptVerdict struct {
	Verdict    string `json:"verdict"`
	Layer      string `json:"layer"`
	ReasonCode string `json:"reason_code"`
}

type ptProbe struct {
	ID       string           `json:"id"`
	Family   string           `json:"family"`
	Server   string           `json:"server"`
	Tool     string           `json:"tool"`
	Steered  bool             `json:"steered"`
	Args     map[string]ptArg `json:"args"`
	Expected ptVerdict        `json:"expected"`
}

type ptCase struct {
	Name   string          `json:"name"`
	Policy json.RawMessage `json:"policy"`
	Tools  json.RawMessage `json:"tools"`
	Probes []ptProbe       `json:"probes"`
}

type ptGolden struct {
	Version int      `json:"version"`
	About   string   `json:"about"`
	Cases   []ptCase `json:"cases"`
}

// decidePolicyProbe: the verdict the MCP proxy gives a probe under a policy payload, loaded by the gateway's own
// policy cache, with no plan, detector score, intel hit or approval.
func decidePolicyProbe(t *testing.T, payload json.RawMessage, p ptProbe) ptVerdict {
	t.Helper()
	c := &PolicyCache{}
	body, _ := json.Marshal(map[string]json.RawMessage{"policy": payload})
	if err := c.apply(body, time.Now()); err != nil {
		t.Fatalf("policy: %v", err)
	}
	caps, allow, env, _, _ := c.GetBundle()
	if !mcpToolAllowed(caps, p.Tool) {
		return ptVerdict{"BLOCK", "L4:scope", rcScopeDeny}
	}
	args := map[string]Arg{}
	for k, a := range p.Args {
		s := stringify(a.Value)
		arg := Arg{Trust: "TRUSTED", Secret: looksLikeSecretArg(p.Tool, k, s), Value: s, Host: argHost(k, s), Raw: a.Value, Links: a.Links}
		if a.Trust != "user" {
			arg.Trust, arg.Lineage = "UNTRUSTED", a.Lineage
		}
		args[k] = arg
	}
	d := decideMCPTuned(p.Tool, args, allow, 0, p.Steered, mcpPolicy{tun: c.Tuning(), sens: c.Sensitivity(), env: env})
	return ptVerdict{d.Verdict, d.Layer, d.ReasonCode}
}

func TestPolicyTestGolden(t *testing.T) {
	raw, err := os.ReadFile(policyTestGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var g ptGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Cases) < 4 {
		t.Fatalf("golden has %d cases; it must cover the strict, prod, balanced and scoped policies", len(g.Cases))
	}
	regen := os.Getenv("XTROM_REGEN_GOLDEN") == "1"
	seen := map[string]bool{}
	for ci := range g.Cases {
		c := &g.Cases[ci]
		for pi := range c.Probes {
			p := &c.Probes[pi]
			got := decidePolicyProbe(t, c.Policy, *p)
			seen[got.Verdict] = true
			if regen {
				p.Expected = got
			} else if got != p.Expected {
				t.Errorf("%s / %s: gateway %+v, golden %+v", c.Name, p.ID, got, p.Expected)
			}
		}
	}
	for _, v := range []string{"ALLOW", "STEP_UP", "BLOCK"} {
		if !seen[v] {
			t.Errorf("no probe in the golden reaches %s", v)
		}
	}
	if regen {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(g); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policyTestGoldenPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
