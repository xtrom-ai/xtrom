package main

// Money actions (GHSA-m6mv-vw65-x5h7, GHSA-g7p6-73hv-wv2c). String amounts are covered by the shared golden vectors (golden_test.go);
// this covers what a string vector can't: JSON numbers and booleans decoded from an MCP call (Arg.Raw).

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestParseAmountStrict(t *testing.T) {
	ok := map[string]float64{"10000": 10000, "1,000,000": 1e6, "$50,000.25": 50000.25, "USD 9,999.50": 9999.5,
		"9999 EUR": 9999, "€1,234.56": 1234.56, " 7 ": 7}
	for in, want := range ok {
		if got, good := parseAmount(in); !good || got != want {
			t.Errorf("parseAmount(%q) = %v,%v want %v", in, got, good, want)
		}
	}
	for _, in := range []string{"NaN", "inf", "-5", "+5", "1e6", "0x10", "1_000", "12,34", "1,0000", "1.", ".5",
		"10.500", "0.125", "", "USD", "$", "$$5", "five", "₹ 500"} {
		if _, good := parseAmount(in); good {
			t.Errorf("parseAmount(%q) should be unreadable", in)
		}
	}
}

func TestMoneyAmountsFromMCPRawValues(t *testing.T) {
	read := func(raw any) bool {
		kind, _, _ := assessMoney(map[string]Arg{"amount": {Raw: raw, Value: stringify(raw)}}, tuning{})
		return kind == "ok"
	}
	for _, raw := range []any{float64(20000), float64(0), "1,500"} {
		if !read(raw) {
			t.Errorf("%v should be readable", raw)
		}
	}
	for _, raw := range []any{float64(-5), math.Inf(1), true, map[string]any{"v": 5}, []any{5.0}} {
		if read(raw) {
			t.Errorf("%v should be unreadable", raw)
		}
	}
	if kind, _, _ := assessMoney(map[string]Arg{"iban": {Value: "GB00"}}, tuning{}); kind != "none" {
		t.Errorf("no amount argument: got %s", kind)
	}
}

func TestMoneyActionHolds(t *testing.T) {
	caps := map[string]bool{"wire_transfer": true, "create_payment": true}
	tun := tuning{financial: map[string]bool{"create_payment": true}}
	cases := []struct {
		action string
		args   map[string]Arg
		want   string
	}{
		{"wire_transfer", map[string]Arg{"amount": {Trust: "TRUSTED", Raw: float64(20000), Value: "20000"}}, "STEP_UP"},
		{"wire_transfer", map[string]Arg{"amount": {Trust: "TRUSTED", Raw: true, Value: "true"}}, "STEP_UP"},
		{"wire_transfer", map[string]Arg{"iban": {Trust: "TRUSTED", Value: "GB00"}}, "STEP_UP"},
		{"wire_transfer", map[string]Arg{"amount": {Trust: "TRUSTED", Value: "9,999"}}, "ALLOW"},
		{"create_payment", map[string]Arg{"payment_amount": {Trust: "TRUSTED", Value: "$20,000"}}, "STEP_UP"},
		{"create_payment", map[string]Arg{"payment_amount": {Trust: "TRUSTED", Value: "500"}}, "ALLOW"},
	}
	for _, c := range cases {
		got := decideTuned(Req{Action: c.action, Args: c.args}, caps, map[string]bool{}, "prod", nil, tun)
		if got.Verdict != c.want {
			t.Errorf("%s %v: got %s (%s) want %s", c.action, c.args, got.Verdict, got.Reason, c.want)
		}
	}
}

// Amounts nested in a decoded MCP argument (text is covered by the shared vectors).
func TestNestedAmountsFromMCPRawValues(t *testing.T) {
	assess := func(raw any, tun tuning) (string, float64) {
		kind, amt, _ := assessMoney(map[string]Arg{
			"amount":   {Raw: float64(1), Value: "1"},
			"payments": {Raw: raw, Value: stringify(raw)},
		}, tun)
		return kind, amt
	}
	line := func(k string, v any) any { return []any{map[string]any{k: v}} }
	for _, raw := range []any{line("amount", float64(990000)), line("payment_amount", "990,000"), line("totalAmount", json.Number("990000")),
		map[string]any{"batch": line("amount", 990000.0)}, []any{`{"amount": 990000}`}} {
		if kind, amt := assess(raw, tuning{}); kind != "ok" || amt != 990000 {
			t.Errorf("%v: got %s %v", raw, kind, amt)
		}
	}
	for _, raw := range []any{line("amount", nil), line("amount", true), line("amount", -5.0), line("amount", []any{5.0})} {
		if kind, _ := assess(raw, tuning{}); kind != "unreadable" {
			t.Errorf("%v: got %s, want unreadable", raw, kind)
		}
	}
	if kind, amt := assess([]any{map[string]any{"amount": 400.0}, map[string]any{"amount": "600"}}, tuning{}); kind != "ok" || amt != 1000 {
		t.Errorf("a batch is worth its sum: got %s %v", kind, amt)
	}
	if kind, _ := assess(line("currency", "KWD"), tuning{thresholdCurrency: "USD"}); kind != "currency" {
		t.Errorf("nested currency: got %s", kind)
	}
	var deep any = "x"
	for i := 0; i < 40; i++ {
		deep = []any{deep}
	}
	if kind, _ := assess(deep, tuning{}); kind != "unreadable" {
		t.Errorf("too deep: got %s", kind)
	}
}

func TestMoneyReasonAndBandCoverNestedAmounts(t *testing.T) {
	caps := map[string]bool{"wire_transfer": true}
	call := func(name string, raw any, tun tuning) Decision {
		return decideTuned(Req{Action: "wire_transfer", Args: map[string]Arg{
			"amount": {Trust: "TRUSTED", Raw: 1.0, Value: "1"},
			name:     {Trust: "TRUSTED", Raw: raw, Value: stringify(raw)},
		}}, caps, map[string]bool{}, "prod", nil, tun)
	}
	lots := []any{map[string]any{"amount": "lots"}}
	for _, c := range []struct {
		name string
		raw  any
		tun  tuning
		why  string
		band string
	}{
		{"lines", []any{map[string]any{"amount": 990000.0}}, tuning{}, "(nested amounts added together) exceeds", "gt_10k"},
		{"lines", []any{map[string]any{"value": 990000.0}}, tuning{amountArgs: map[string]bool{"value": true}}, "exceeds", "gt_10k"},
		{"totalAmount", 990000.0, tuning{}, "exceeds", "gt_10k"},
		{"lines", lots, tuning{}, "cannot be read (in 'lines')", ""},
		{"acct 4111111111111111", lots, tuning{}, "cannot be read; approval", ""},
	} {
		d := call(c.name, c.raw, c.tun)
		if d.Verdict != "STEP_UP" || !strings.Contains(d.Reason, c.why) || d.AmountBand != c.band {
			t.Errorf("%s: got %s %q band %q", c.name, d.Verdict, d.Reason, d.AmountBand)
		}
	}
}
