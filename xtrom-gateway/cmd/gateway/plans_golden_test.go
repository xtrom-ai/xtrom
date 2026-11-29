package main

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Parity with the engine reference (xtrom-engine/plan_golden.json): the gateway's plan matcher and list
// extraction, decided through /v1/authorize's decideTuned. /v1/authorize has no session taint, so the vectors
// about it are covered on the MCP path instead (plans_test.go).
type goldenPlan struct {
	Policy struct {
		Capabilities []string          `json:"capabilities"`
		Allowlist    []string          `json:"allowlist_hosts"`
		Env          string            `json:"env"`
		Sensitivity  map[string]string `json:"sensitivity"`
		Directory    []string          `json:"directory_tools"`
		Known        []string          `json:"known_destinations"`
	} `json:"policy"`
	Secret  string `json:"secret"`
	Vectors []struct {
		Note    string `json:"note"`
		Step    *planStep
		Action  string                                   `json:"action"`
		Args    map[string]struct{ Value, Trust string } `json:"args"`
		Ctx     bool                                     `json:"context_tainted"`
		Choices map[string]map[string][]string           `json:"choices"`
		Want    [2]string                                `json:"want"`
	} `json:"vectors"`
	Extract []struct {
		Note   string   `json:"note"`
		Field  string   `json:"field"`
		Result any      `json:"result"`
		Want   []string `json:"want"`
	} `json:"extract"`
}

func loadGoldenPlan(t *testing.T) goldenPlan {
	t.Helper()
	b, err := os.ReadFile("../../../xtrom-engine/plan_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g goldenPlan
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPlanGolden_AuthorizePath(t *testing.T) {
	g := loadGoldenPlan(t)
	level := map[string]int{"LOW": 0, "MEDIUM": 1, "HIGH": 2}
	sensOv := map[string]int{}
	for k, v := range g.Policy.Sensitivity {
		sensOv[k] = level[v]
	}
	tun := tuning{known: set(strings.Join(g.Policy.Known, ",")), directory: set(strings.Join(g.Policy.Directory, ","))}
	caps, allow := set(strings.Join(g.Policy.Capabilities, ",")), set(strings.Join(g.Policy.Allowlist, ","))
	ran := 0
	for _, v := range g.Vectors {
		if v.Ctx {
			continue
		}
		ran++
		args := map[string]Arg{}
		for k, a := range v.Args {
			args[k] = Arg{Trust: a.Trust, Value: a.Value, Secret: strings.Contains(a.Value, g.Secret)}
		}
		ch := planChoices{}
		for tool, fs := range v.Choices {
			ch[tool] = map[string]map[string]bool{}
			for f, vals := range fs {
				ch[tool][f] = set(strings.Join(vals, ","))
			}
		}
		req := Req{Identity: "golden", Action: v.Action, Args: args}
		if v.Step != nil {
			req.planned = planMatches(*v.Step, v.Action, args,
				planEnv{choices: ch, readOnly: readOnlyAction(sensOv, tun), known: tun.known, directory: tun.directory})
		}
		d := decideTuned(req, caps, allow, g.Policy.Env, sensOv, tun)
		if got := [2]string{d.Verdict, d.ReasonCode}; got != v.Want {
			t.Errorf("%s: got %v want %v", v.Note, got, v.Want)
		}
	}
	if ran < 25 {
		t.Fatalf("ran only %d vectors", ran)
	}
}

func TestPlanGolden_Extract(t *testing.T) {
	for _, x := range loadGoldenPlan(t).Extract {
		got := extractChoices(x.Result, x.Field)
		if len(got) == 0 && len(x.Want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, x.Want) {
			t.Errorf("%s: got %v want %v", x.Note, got, x.Want)
		}
	}
}
