// The money rule's reading of a call (core.assess_money), and the amounts nested inside its arguments.
package main

import (
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

// nestedMoneyDepth: how deep an amount is looked for inside lists, objects and JSON text. Deeper counts as an amount
// that can't be read, so a person decides.
const nestedMoneyDepth = 32

// mentionsAmount is wider than isAmountArg: "totalAmount" and "amounts" count too. It only ever adds an amount to a
// call that already names one, so it can make the money rule stricter and never looser (core._mentions_amount).
func mentionsAmount(name string, extra map[string]bool) bool {
	n := strings.ToLower(name)
	return isAmountArg(name) || extra[n] || (strings.Contains(n, "amount") && !strings.Contains(n, "currency"))
}

// readAmountValue reads a decoded JSON value: a non-negative finite number, or text by readAmount's rule.
func readAmountValue(raw any) (float64, string, bool) {
	switch v := raw.(type) {
	case float64:
		return v, "", !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
	case json.Number:
		x, err := v.Float64()
		return x, "", err == nil && !math.IsInf(x, 0) && x >= 0
	case string:
		return readAmount(v)
	}
	return 0, "", false
}

// nestedMoney collects every amount and currency below the top level of a money call (core._NestedMoney). Decoded
// values are walked; text that starts with [ or { is scanned for `name: value` pairs without parsing it, so repeated
// names, a second document, single quotes and bare names are all seen. Identical in every runtime (fuzz_golden.json).
type nestedMoney struct {
	extra      map[string]bool // lower-cased
	amounts    []float64
	currencies []string // upper-cased; "?" when it can't be read
	unreadable bool
}

func (m *nestedMoney) found() bool { return len(m.amounts) > 0 || m.unreadable }

// total is the sum in sorted order: the same whatever order a map is walked in.
func (m *nestedMoney) total() float64 {
	sort.Float64s(m.amounts)
	sum := 0.0
	for _, a := range m.amounts {
		sum += a
	}
	return sum
}

// pair records a named value. false: the name is neither an amount nor a currency.
func (m *nestedMoney) pair(name string, raw any) bool {
	if mentionsAmount(name, m.extra) {
		amt, cur, ok := readAmountValue(raw)
		if !ok {
			m.unreadable = true
			return true
		}
		m.amounts = append(m.amounts, amt)
		if cur != "" {
			m.currencies = append(m.currencies, cur)
		}
		return true
	}
	if strings.Contains(strings.ToLower(name), "currency") {
		cur := "?"
		if s, ok := raw.(string); ok {
			cur = strings.ToUpper(trimWs(s))
		}
		m.currencies = append(m.currencies, cur)
		switch raw.(type) {
		case map[string]any, []any:
			return false
		}
		return true
	}
	return false
}

func (m *nestedMoney) walk(v any, depth int) {
	switch x := v.(type) {
	case string:
		t := strings.TrimLeft(x, " \t\r\n")
		if t == "" || (t[0] != '[' && t[0] != '{') {
			return
		}
		if depth >= nestedMoneyDepth {
			m.unreadable = true
			return
		}
		m.scan(t, depth+1)
	case []any:
		if len(x) > 0 && depth >= nestedMoneyDepth {
			m.unreadable = true
			return
		}
		for _, y := range x {
			if m.unreadable {
				return
			}
			m.walk(y, depth+1)
		}
	case map[string]any:
		if len(x) > 0 && depth >= nestedMoneyDepth {
			m.unreadable = true
			return
		}
		for k, y := range x {
			if m.unreadable {
				return
			}
			if !m.pair(k, y) {
				m.walk(y, depth+1)
			}
		}
	}
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '-'
}

func isQuoteByte(c byte) bool { return c == '"' || c == '\'' }

func isWsByte(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func skipWsAt(t string, i int) int {
	for i < len(t) && isWsByte(t[i]) {
		i++
	}
	return i
}

// quotedAt returns the quoted text starting at t[i] and the index after it, JSON escapes decoded. false: it never ends.
func quotedAt(t string, i int) (string, int, bool) {
	q := t[i]
	i++
	var out strings.Builder
	for i < len(t) && t[i] != q {
		if t[i] != '\\' || i+1 >= len(t) {
			out.WriteByte(t[i])
			i++
			continue
		}
		e := t[i+1]
		i += 2
		if e == 'u' && i+4 <= len(t) {
			if cp, err := strconv.ParseUint(t[i:i+4], 16, 32); err == nil {
				out.WriteRune(rune(cp)) // a surrogate half is written as U+FFFD
				i += 4
				continue
			}
		}
		switch e {
		case 'b':
			e = '\b'
		case 'f':
			e = '\f'
		case 'n':
			e = '\n'
		case 'r':
			e = '\r'
		case 't':
			e = '\t'
		}
		out.WriteByte(e) // a multi-byte character's other bytes follow as ordinary text
	}
	return out.String(), i + 1, i < len(t)
}

func (m *nestedMoney) scan(t string, depth int) {
	var prev byte // the last byte that isn't whitespace: a quote opens only after [ { ( , or :
	i := 0
	for i < len(t) && !m.unreadable {
		c := t[i]
		opens := isQuoteByte(c) && prev != 0 && strings.IndexByte("[{(,:", prev) >= 0
		word, quoted := "", false
		if opens {
			var end int
			if word, end, quoted = quotedAt(t, i); quoted {
				i = end
			}
		}
		if !quoted {
			if !isNameByte(c) {
				if !isWsByte(c) {
					prev = c
				}
				i++
				continue
			}
			j := i
			for j < len(t) && isNameByte(t[j]) {
				j++
			}
			word, i = t[i:j], j
		}
		prev = 'a'
		colon := skipWsAt(t, i)
		if colon >= len(t) || t[colon] != ':' {
			if quoted {
				m.walk(word, depth) // text that may hold more structure of its own
			}
			continue
		}
		i, prev = colon+1, ':'
		if !mentionsAmount(word, m.extra) && !strings.Contains(strings.ToLower(word), "currency") {
			continue
		}
		i = skipWsAt(t, i)
		var raw any // nothing, a list or an object: not an amount that can be read
		if i < len(t) {
			if v, end, ok := "", 0, false; isQuoteByte(t[i]) {
				if v, end, ok = quotedAt(t, i); ok {
					raw, i = v, end
				}
			}
			if raw == nil && t[i] != '[' && t[i] != '{' {
				j := i
				for j < len(t) && t[j] != ',' && t[j] != ']' && t[j] != '}' && !isWsByte(t[j]) {
					j++
				}
				raw, i = t[i:j], j
			}
		}
		if raw != nil {
			prev = 'a'
		}
		m.pair(word, raw)
	}
}

// structured is an argument as the nested reading sees it: decoded from an MCP call, else its text.
func (a Arg) structured() any {
	if a.Raw != nil {
		return a.Raw
	}
	return a.Value
}

// assessMoney is the money rule's reading of a call (core.assess_money): "ok" with the amount, or "none" (no amount
// argument), "unreadable", or "currency" (another currency than thresholdCurrency, when set). The amount is the larger
// of the largest top-level amount and the sum of every amount inside the call's lists, objects and JSON text. A call
// whose only amounts are nested is still "none": nested amounts can make a call wait, never let one through.
func assessMoney(args map[string]Arg, t tuning) (string, float64, string) {
	want := strings.ToUpper(trimWs(t.thresholdCurrency))
	mx, named := 0.0, false
	nested := &nestedMoney{extra: t.amountArgs}
	badCurrency := func(cur string) (string, float64, string) {
		if len(cur) != 3 || strings.Trim(cur, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			cur = "?"
		}
		return "currency", 0, cur
	}
	for k, a := range args {
		direct := isAmountArg(k) || t.amountArgs[strings.ToLower(k)]
		isCurrency := want != "" && hasToken(k, "currency")
		switch {
		case direct || (!isCurrency && mentionsAmount(k, nil)):
			amt, cur, ok := readAmountValue(a.structured())
			if !ok {
				return "unreadable", 0, ""
			}
			if want != "" && cur != "" && cur != want {
				return "currency", 0, cur
			}
			mx, named = math.Max(mx, amt), named || direct
		case isCurrency:
			cur := ""
			if s, ok := a.structured().(string); ok {
				cur = strings.ToUpper(trimWs(s))
			}
			if cur != want {
				return badCurrency(cur)
			}
		default:
			nested.walk(a.structured(), 0)
		}
	}
	if !named {
		return "none", 0, ""
	}
	if nested.unreadable {
		return "unreadable", 0, ""
	}
	if want != "" {
		for _, cur := range nested.currencies {
			if cur != want {
				return badCurrency(cur)
			}
		}
	}
	return "ok", math.Max(mx, nested.total()), ""
}

// hasNestedAmount: the call carries amounts below its top level, so its `amount` alone doesn't say how much it moves.
func hasNestedAmount(args map[string]Arg) bool {
	nested := &nestedMoney{}
	for k, a := range args {
		if !isAmountArg(k) {
			nested.walk(a.structured(), 0)
		}
	}
	return nested.found()
}
