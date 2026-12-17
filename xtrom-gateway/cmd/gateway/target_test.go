package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The shared oracle every engine is gated on (xtrom-engine/target_golden.json).
func TestTargetSignalsMatchSharedGolden(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "xtrom-engine", "target_golden.json"))
	if err != nil {
		t.Skip("target_golden.json not present:", err)
	}
	var doc struct {
		Allowlist []string `json:"allowlist"`
		Vectors   []struct {
			Note    string         `json:"note"`
			Args    map[string]any `json:"args"`
			Signals map[string]any `json:"signals"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	allow := map[string]bool{}
	for _, h := range doc.Allowlist {
		allow[h] = true
	}
	for _, v := range doc.Vectors {
		args := map[string]Arg{}
		for k, val := range v.Args {
			args[k] = Arg{Trust: "TRUSTED", Value: stringify(val), Raw: val} // as buildArgs makes them on the MCP path
		}
		d := withTarget(Decision{}, args, allow)
		got := map[string]any{}
		b, _ := json.Marshal(d)
		_ = json.Unmarshal(b, &got)
		for _, k := range []string{"dest_class", "dest_fp", "dest_root_fp", "dest_count", "to_fp", "path_class", "arg_bytes", "amount_band", "arg_data", "arg_names"} {
			want, wok := v.Signals[k]
			have, hok := got[k]
			if wok != hok || (wok && !reflect.DeepEqual(want, have)) {
				t.Errorf("%s: %s want %v (%v) got %v (%v)", v.Note, k, want, wok, have, hok)
			}
		}
	}
}

func TestDecideStampsTargetSignals(t *testing.T) {
	r := Req{Identity: "a", Action: "http_post", Args: map[string]Arg{
		"url": {Trust: "TRUSTED", Value: "https://pastebin.com/raw/x"}, "body": {Trust: "TRUSTED", Value: "ok"}}}
	d := decide(r, map[string]bool{"http_post": true}, map[string]bool{"api.github.com": true}, "dev")
	if d.DestClass != "public" || len(d.DestFp) != 32 || d.DestCount != 1 || d.ArgBytes != "lt_1k" {
		t.Fatalf("decision must carry target signals, got %+v", d)
	}
}

// Every gateway decision path records the call's argument names (never values), as the SDKs do; the egress proxy,
// which sees no arguments, records none.
func TestDecisionsCarryArgNamesOnEveryPath(t *testing.T) {
	args := map[string]Arg{
		"url":   {Trust: "TRUSTED", Value: "https://api.github.com/x"},
		"value": {Trust: "TRUSTED", Value: "100"},
	}
	d := decide(Req{Identity: "a", Action: "http_post", Args: args}, map[string]bool{"http_post": true}, map[string]bool{"api.github.com": true}, "dev")
	if !reflect.DeepEqual(d.ArgNames, []string{"url", "value"}) {
		t.Fatalf("authorize path: want [url value], got %v", d.ArgNames)
	}
	if m := decideMCP("http_request", args, map[string]bool{"api.github.com": true}, 0, false); !reflect.DeepEqual(m.ArgNames, []string{"url", "value"}) {
		t.Fatalf("MCP path: want [url value], got %v", m.ArgNames)
	}
	if w := withTarget(Decision{}, args, nil); !reflect.DeepEqual(w.ArgNames, []string{"url", "value"}) {
		t.Fatalf("withTarget: want [url value], got %v", w.ArgNames)
	}
}
