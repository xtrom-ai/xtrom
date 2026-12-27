// The money rule's reading of a call (core.assess_money), and the amounts nested inside its arguments.
package main

import (
	"encoding/json"
	"fmt"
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

// notAnAmount: a name that only mentions an amount ("amountType", "amount_status"), with a value that can't be one:
// words with no digit, true, false or nothing (core._not_an_amount). A name that ends in amount, or is in amount_args,
// is always read.
func notAnAmount(name string, raw any, extra map[string]bool) bool {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, "amount") || strings.HasSuffix(n, "amounts") || extra[n] {
		return false
	}
	switch v := raw.(type) {
	case nil, bool:
		return true
	case string:
		for i := 0; i < len(v); i++ {
			if v[i] >= 0x80 || v[i] >= '0' && v[i] <= '9' {
				return false
			}
		}
		return true
	}
	return false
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
// values are walked; text with a [ or { in it is scanned from there for `name: value` pairs without parsing it, so a
// code block, quoted JSON, repeated names, a second document, single quotes and bare names are all seen. Identical in every runtime (fuzz_golden.json).
type nestedMoney struct {
	extra      map[string]bool // lower-cased
	amounts    []float64
	currencies []string // upper-cased; "?" when it can't be read
	unreadable bool
}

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
		if notAnAmount(name, raw, m.extra) {
			if s, ok := raw.(string); ok && strings.Contains(strings.ToLower(name), "currency") { // amount_currency
				m.currencies = append(m.currencies, strings.ToUpper(trimWs(s)))
			}
			return true
		}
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
		start := structureAt(x)
		if start < 0 {
			return
		}
		if depth >= nestedMoneyDepth {
			m.unreadable = true
			return
		}
		m.scan(x[start:], depth+1)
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

// structureAt is where the first list or object in a text starts, or the quote around it. -1: the text has neither.
func structureAt(t string) int {
	at := strings.IndexAny(t, "[{")
	if at < 0 {
		return -1
	}
	if first := skipWsAt(t, 0); isQuoteByte(t[first]) {
		return first
	}
	j := at - 1
	for j >= 0 && isWsByte(t[j]) {
		j--
	}
	if j >= 0 && isQuoteByte(t[j]) {
		return j
	}
	return at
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
	var prev byte // the last byte that isn't whitespace: a quote opens first or after [ { ( , : =
	i := 0
	for i < len(t) && !m.unreadable {
		c := t[i]
		opens := isQuoteByte(c) && (prev == 0 || strings.IndexByte("[{(,:=", prev) >= 0)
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
		var raw any = noValue{} // nothing, a list or an object: not an amount that can be read
		read := false
		if i < len(t) {
			if v, end, ok := "", 0, false; isQuoteByte(t[i]) {
				if v, end, ok = quotedAt(t, i); ok {
					raw, i, read = v, end, true
				}
			}
			if !read && t[i] != '[' && t[i] != '{' {
				j := i
				for j < len(t) && t[j] != ',' && t[j] != ']' && t[j] != '}' && !isWsByte(t[j]) {
					j++
				}
				raw, i, read = t[i:j], j, true
			}
		}
		if read {
			prev = 'a'
		}
		m.pair(word, raw)
	}
}

// noValue stands for a list, an object or nothing where a scanned text should have an amount.
type noValue struct{}

// structured is an argument as the nested reading sees it: decoded from an MCP call, else its text.
func (a Arg) structured() any {
	if a.Raw != nil {
		return a.Raw
	}
	return a.Value
}

// assessMoney is the money rule's reading of a call (core.assess_money): "ok" with the amount ("nested" when nested
// amounts decided it), or "none" (no amount argument), "unreadable" (and the argument it is in), or "currency" (another
// currency than thresholdCurrency, when set). The amount is the larger of the largest top-level amount and the sum of
// every amount inside the call's lists, objects and JSON text. A call whose only amounts are nested is still "none":
// nested amounts can make a call wait, never let one through.
func assessMoney(args map[string]Arg, t tuning) (string, float64, string) {
	want := strings.ToUpper(trimWs(t.thresholdCurrency))
	largest, named := 0.0, false
	nested := &nestedMoney{extra: t.amountArgs}
	unreadable, unreadableIn := false, ""
	badCurrency := func(cur string) (string, float64, string) {
		if len(cur) != 3 || strings.Trim(cur, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			cur = "?"
		}
		return "currency", 0, cur
	}
	for _, k := range sortedArgs(args) {
		raw := args[k].structured()
		direct := isAmountArg(k) || t.amountArgs[strings.ToLower(k)]
		switch {
		case direct || mentionsAmount(k, nil):
			if !direct && notAnAmount(k, raw, nil) {
				continue
			}
			amt, cur, ok := readAmountValue(raw)
			if !ok {
				return "unreadable", 0, shownName(k)
			}
			if want != "" && cur != "" && cur != want {
				return "currency", 0, cur
			}
			largest, named = math.Max(largest, amt), named || direct
		case want != "" && strings.Contains(strings.ToLower(k), "currency"):
			cur := ""
			if s, ok := raw.(string); ok {
				cur = strings.ToUpper(trimWs(s))
			}
			if cur != want {
				return badCurrency(cur)
			}
		default:
			nested.walk(raw, 0)
			if nested.unreadable && !unreadable {
				unreadable, unreadableIn = true, shownName(k)
			}
		}
	}
	if !named {
		return "none", 0, ""
	}
	if unreadable {
		return "unreadable", 0, unreadableIn
	}
	if want != "" {
		sort.Strings(nested.currencies)
		for _, cur := range nested.currencies {
			if cur != want {
				return badCurrency(cur)
			}
		}
	}
	if total := nested.total(); total > largest {
		return "ok", total, "nested"
	}
	return "ok", largest, ""
}

func sortedArgs(args map[string]Arg) []string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// shownName is an argument's name for a reason, or "" when it isn't a plain name or could carry data (see argNamesOf).
func shownName(k string) string {
	if !argNameRe.MatchString(k) || argNameDataRe.MatchString(k) {
		return ""
	}
	return k
}

// amountMoved is the amount for amount_band: what the money rule compares, so an approver never sees a small `amount`
// that stands in for a large batch (core._amount_moved). false when any part can't be read, or when a call with no
// amount argument is within the built-in hold.
func amountMoved(args map[string]Arg, amountArgs map[string]bool) (float64, bool) {
	moved, seen, named := math.Inf(-1), false, false
	nested := &nestedMoney{extra: amountArgs}
	for k, a := range args {
		raw := a.structured()
		direct := isAmountArg(k) || amountArgs[strings.ToLower(k)]
		if !direct && !mentionsAmount(k, nil) {
			nested.walk(raw, 0)
			continue
		}
		if !direct && notAnAmount(k, raw, nil) {
			continue
		}
		amt, ok := 0.0, false
		if k == "amount" {
			amt, ok = amountOf(args)
		}
		if !ok {
			amt, _, ok = readAmountValue(raw)
		}
		if !ok || math.IsNaN(amt) || math.IsInf(amt, 0) {
			return 0, false
		}
		moved, seen, named = math.Max(moved, amt), true, named || direct
	}
	if nested.unreadable || !seen && len(nested.amounts) == 0 {
		return 0, false
	}
	moved = math.Max(moved, nested.total())
	return moved, !math.IsInf(moved, 0) && (named || moved > transferStepupThreshold)
}

// moneyHold is the money rule for a call that moves money, the same on every gateway path: why it waits for a person,
// or "" when its amount can be read and is within the threshold.
func moneyHold(action string, args map[string]Arg, tun tuning) string {
	kind, amt, detail := assessMoney(args, tun)
	switch kind {
	case "none":
		return fmt.Sprintf("money action '%s' has no amount argument; approval required", action)
	case "unreadable":
		where := ""
		if detail != "" {
			where = " (in '" + detail + "')"
		}
		return fmt.Sprintf("money action '%s' has an amount that cannot be read%s; approval required", action, where)
	case "currency":
		if detail == "?" {
			detail = "an unclear currency"
		}
		return fmt.Sprintf("money action '%s' is in %s, not the threshold currency %s; approval required", action, detail,
			strings.ToUpper(trimWs(tun.thresholdCurrency)))
	}
	if amt <= tun.threshold() {
		return ""
	}
	added := ""
	if detail == "nested" {
		added = " (nested amounts added together)"
	}
	return fmt.Sprintf("%s%s exceeds %g threshold", action, added, tun.threshold())
}
