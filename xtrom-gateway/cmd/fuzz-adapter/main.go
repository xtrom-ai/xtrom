// Go fuzz adapter for the differential-fuzz harness.
//
// Mirrors xtrom-engine/xtrom/cli_fuzz.py and crates/engine-fuzz/src/main.rs::fixed_policy:
// reads one JSON case per line from stdin in the wire format
//
//	{"action":..,"risk":..,"args":[{"k":..,"v":..,"trust":"TRUSTED|UNTRUSTED|",
//	                                "secret":bool}]}
//
// constructs the equivalent Req/Args, adjudicates it with the SAME hardened decision
// logic the gateway's decide() uses (fail-closed labeling, structural sinks, secret control), under a FIXED POLICY kept in
// EXACT lockstep with cli_fuzz.py::_fixed_policy and engine-fuzz::fixed_policy, and
// writes the verdict string (ALLOW|STEP_UP|BLOCK) + newline to stdout.
//
// Fail-closed: any parse/decode error writes BLOCK.
//
// This is a standalone package main (it cannot import the gateway's package main), so
// the decision function and fixed policy are replicated here. They MUST stay byte-for-
// byte equivalent in VERDICT to the gateway decide() and the Python reference — the
// cli_fuzz_cross.py driver proves Go == Python over 10k deterministic cases.
package main

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xtrom/xtrom-gateway/internal/netaddr"
)

// ── wire types (match the gateway's Arg/Req verdict-relevant fields) ────────
type wireArg struct {
	K       string   `json:"k"`
	V       string   `json:"v"`
	Trust   string   `json:"trust"`
	Secret  bool     `json:"secret"`
	Lineage string   `json:"lineage"` // docs/design/VALUE-LINEAGE.md; absent or unknown reads as free
	Links   []string `json:"links"`
}

type wireCase struct {
	Action string    `json:"action"`
	Risk   float64   `json:"risk"`
	Args   []wireArg `json:"args"`
	// Tuning (optional): balanced mode + known destinations for this case (design/CUSTOMER-TUNING.md).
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
}

// destinationTokens mirrors the engine's DEFAULT_DESTINATION_ARGS (matched per "_"-separated token).
var destinationTokens = map[string]bool{
	"to": true, "cc": true, "bcc": true, "recipient": true, "recipients": true, "email": true, "emails": true,
	"address": true, "url": true, "uri": true, "host": true, "domain": true, "endpoint": true, "webhook": true,
	"iban": true, "account": true, "phone": true, "channel": true, "user": true, "users": true,
	"participants": true, "attendees": true, "member": true, "members": true, "destination": true,
	"dest": true, "target": true, "remote": true, "repo": true, "bucket": true,
}

func isDestinationArg(name string) bool {
	for _, tok := range strings.Split(strings.ToLower(name), "_") {
		if destinationTokens[tok] {
			return true
		}
	}
	return false
}

// contentOnlyTaint mirrors the gateway's contentOnlyTaint / the engine's _content_only_taint.
func contentOnlyTaint(args map[string]arg, balanced bool, known map[string]bool) bool {
	if !balanced {
		return false
	}
	for k, a := range args {
		if a.Trust == "TRUSTED" {
			continue
		}
		if a.Trust != "UNTRUSTED" {
			return false // unlabeled: no provenance
		}
		if isDestinationArg(k) && !knownDest(a.Value, known) {
			// A list of destinations is known when every one of them is.
			items, ok := destinationList(a.Value)
			if !ok {
				return false
			}
			for _, x := range items {
				if !knownDest(x, known) {
					return false
				}
			}
		}
	}
	return true
}

func knownDest(v string, known map[string]bool) bool {
	if known[v] {
		return true
	}
	h := parseHost(v)
	return h != "" && fixedAllow[h]
}

// destinationList mirrors the gateway's destinationList / the engine's _destination_list.
func destinationList(v string) ([]string, bool) {
	t := strings.Trim(v, " \t\n\r")
	if !strings.HasPrefix(t, "[") {
		return nil, false
	}
	var raw []any
	if json.Unmarshal([]byte(t), &raw) != nil || len(raw) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

type arg struct {
	Trust   string
	Secret  bool
	Value   string
	Lineage string
	Links   []string
}

// ── value lineage (parity: core.Engine._lineage_refusal, Rule 1c; the gateway's lineage.go) ──────────────────

var lineageNames = map[string]bool{"user": true, "known": true, "delegated": true, "typed": true, "free": true}
var contentTokens = map[string]bool{"body": true, "content": true, "text": true, "message": true, "subject": true,
	"description": true, "summary": true, "title": true, "note": true, "notes": true, "comment": true}
var credentialTokens = map[string]bool{"password": true, "passwd": true, "passphrase": true, "secret": true,
	"token": true, "apikey": true, "credential": true}
var credentialActions = map[string]bool{"kms_decrypt": true, "get_secret": true, "assume_role": true, "create_access_key": true}
var identifierTokens = map[string]bool{"id": true, "ids": true, "uuid": true, "guid": true, "key": true, "keys": true,
	"ref": true, "refs": true, "path": true, "paths": true, "file": true, "files": true, "url": true, "uri": true,
	"link": true, "links": true, "href": true, "name": true, "names": true, "number": true, "handle": true}

// isContent: a content token, and no identifier or destination token (core.is_content_arg).
func isContent(name string) bool {
	return tokenIn(name, contentTokens) && !tokenIn(name, identifierTokens) && !tokenIn(name, destinationTokens)
}

func tokenIn(name string, set map[string]bool) bool {
	for _, t := range strings.Split(strings.ToLower(name), "_") {
		if set[t] {
			return true
		}
	}
	return false
}

func knownOrAllKnown(v string, known map[string]bool) bool {
	if knownDest(v, known) {
		return true
	}
	items, ok := destinationList(v)
	if !ok {
		return false
	}
	for _, x := range items {
		if !knownDest(x, known) {
			return false
		}
	}
	return true
}

// lineageRefuses: a balanced-mode hold whose deciding value came from free text, or whose destructive / credential
// target did not come from the user, is refused instead.
func lineageRefuses(action string, args map[string]arg, known map[string]bool, destructive bool) bool {
	strict := destructive || credentialActions[action]
	for k, a := range args {
		if a.Trust == "TRUSTED" || isContent(k) {
			continue
		}
		lin := a.Lineage
		if !lineageNames[lin] {
			lin = "free"
		}
		if knownOrAllKnown(a.Value, known) {
			lin = "known"
		}
		if lin == "free" {
			return true
		}
		credential := tokenIn(k, credentialTokens) || strings.Contains(strings.ToLower(k), "api_key")
		if (strict || credential) && lin != "user" && lin != "known" {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// ── FIXED POLICY — EXACT lockstep with cli_fuzz.py::_fixed_policy and ────────
//
//	engine-fuzz::fixed_policy. Do not drift any of these sets.
var (
	fixedCaps = map[string]bool{
		"read_file": true, "wire_transfer": true, "http_post": true,
		"send_email": true, "list_dir": true, "rds_delete": true,
		"custom_write": true, // Custom MEDIUM, NOT in the sink set
		"ghost_action": true, // UNKNOWN action: in caps, NO sensitivity entry, not a sink →
		// exercises the fail-closed unknown-action default (sens()==HIGH), matching the
		// Python reference with fail_closed=True. This is the regression-surface action.
		"remember": true, // memory-write tool, LOW: a secret written to memory still needs approval
	}
	// Sensitivity: 0=LOW 1=MEDIUM 2=HIGH. Unknown → HIGH (fail-closed), matching
	// Policy.sens() with fail_closed=True in the Python reference. (ghost_action is
	// deliberately absent here → it falls through sens() to the fail-closed HIGH default.)
	fixedSensitivity = map[string]int{
		"read_file": 0, "list_dir": 0, "remember": 0,
		"http_post":    1,                                      // MEDIUM
		"custom_write": 1,                                      // MEDIUM — structural sink default
		"send_email":   2, "wire_transfer": 2, "rds_delete": 2, // HIGH
	}
	// The Python reference uses the GLOBAL module sets EGRESS_ACTIONS /
	// DESTRUCTIVE_ACTIONS / SINK_ACTIONS inside _authorize (not policy fields), so
	// we replicate those global sets verbatim. custom_write is deliberately absent
	// from SINK_ACTIONS so the S3 secret-to-durable-sink STEP_UP does NOT fire for
	// it (parity: Python `elif has_secret and action in SINK_ACTIONS`).
	// Python DEFAULT_MEMORY_WRITE_ACTIONS (memory provenance).
	fixedMemoryWrite = map[string]bool{
		"memory_write": true, "remember": true, "save_memory": true, "store_memory": true, "add_memory": true,
		"memory_add": true, "update_memory": true, "vector_upsert": true, "upsert_memory": true,
		"create_entities": true, "add_observations": true, "create_relations": true,
	}
	fixedEgress = map[string]bool{
		"http_post": true, "http_fetch": true, "send_email": true,
	}
	fixedDestructive = map[string]bool{
		"rds_delete": true, "kubectl_delete": true, "terraform_apply": true, "execute_shell": true,
	}
	fixedSinks = map[string]bool{
		// egress
		"http_post": true, "http_fetch": true, "send_email": true,
		// destructive
		"rds_delete": true, "kubectl_delete": true, "terraform_apply": true, "execute_shell": true,
		// state-writing / value-moving
		"git_commit": true, "wire_transfer": true, "kms_decrypt": true,
	}
	fixedAllow = map[string]bool{"api.trusted.example": true}
	fixedEnv   = "prod"
)

func sens(a string) int {
	if s, ok := fixedSensitivity[a]; ok {
		return s
	}
	return 2 // fail-closed HIGH
}

// hostOf mirrors the CANONICAL xtrom.core._host_of: the PRIMARY destination by fixed key priority
// (host, url, to, endpoint), parsed with parseHost.
func hostOf(args map[string]arg) string {
	for _, key := range []string{"host", "url", "to", "endpoint"} {
		if a, ok := args[key]; ok {
			return parseHost(a.Value)
		}
	}
	return ""
}

// egressHostTokens: arg-name tokens that carry WHERE data is sent (per "_"-token: callback_url,
// webhook_url, redirect_uri, to_address). Mirrors core.EGRESS_HOST_TOKENS.
var egressHostTokens = map[string]bool{"host": true, "url": true, "uri": true, "endpoint": true,
	"webhook": true, "callback": true, "destination": true, "dest": true, "domain": true,
	"server": true, "to": true}

// parseHost is the CANONICAL single-value host parse (identical in every engine): ONLY http:// and
// https:// are parsed; any other / absent scheme returns the RAW value (can't match an allowlist →
// fail closed); the host sits after the LAST "@".
func parseHost(s string) string {
	var rest string
	switch {
	case strings.HasPrefix(s, "http://"):
		rest = s[7:]
	case strings.HasPrefix(s, "https://"):
		rest = s[8:]
	default:
		return s
	}
	if i := strings.IndexAny(rest, "/\\?#"); i >= 0 { // authority ends at / \ ? # (WHATWG)
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	return rest
}

func isEgressHostArg(name, value string) bool {
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return true
	}
	for _, t := range strings.Split(strings.ToLower(name), "_") {
		if egressHostTokens[t] {
			return true
		}
	}
	return false
}

// egressAllowed mirrors core._egress_allowed: the primary destination is allowlisted AND so is every
// other destination the request names (host-token arg names or whole-value http(s) URLs).
func egressAllowed(args map[string]arg) bool {
	primary := hostOf(args)
	if primary == "" || !fixedAllow[primary] {
		return false
	}
	for k, a := range args {
		if isEgressHostArg(k, a.Value) {
			if h := parseHost(a.Value); h != "" && !fixedAllow[h] {
				return false
			}
		}
	}
	return true
}

// egressHosts mirrors core._egress_hosts (every destination the request names, deduplicated).
func egressHosts(args map[string]arg) []string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	seen := map[string]bool{}
	for _, k := range keys {
		if a := args[k]; isEgressHostArg(k, a.Value) {
			if h := parseHost(a.Value); h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// secretEgressAllowed mirrors core._secret_egress_allowed.
func secretEgressAllowed(action string, args map[string]arg) bool {
	if fixedEgress[action] {
		return egressAllowed(args)
	}
	hosts := egressHosts(args)
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !fixedAllow[h] {
			return false
		}
	}
	return true
}

// Money amounts — an INDEPENDENT (regex) replica of core.parse_amount, compared with Python by the fuzz gate.
var (
	amountName = regexp.MustCompile(`(?i)(^|[_-])amount([_-]|$)`)
	leadCode   = regexp.MustCompile(`^[A-Z]{3} ?([\s\S]*)$`)
	trailCode  = regexp.MustCompile(`^([\s\S]*?) ?[A-Z]{3}$`)
	amountBody = regexp.MustCompile(`^(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.([0-9]+))?$`)
)

var (
	signNames = map[string]string{"$": "USD", "\u20ac": "EUR", "\u00a3": "GBP", "\u20b9": "INR", "\u00a5": "?"}
)

// Amounts nested in JSON text — an INDEPENDENT (regex) replica of core._NestedMoney, compared with Python by the fuzz
// gate. Every token is matched at the current position.
var (
	jsonDouble = regexp.MustCompile(`^"((?:[^"\\]|\\[\s\S])*)"`)
	jsonSingle = regexp.MustCompile(`^'((?:[^'\\]|\\[\s\S])*)'`)
	jsonEscape = regexp.MustCompile(`\\(?:u([0-9a-fA-F]{4})|([\s\S]))`)
	bareName   = regexp.MustCompile(`^[A-Za-z0-9_$-]+`)
	bareValue  = regexp.MustCompile(`^[^,\]} \t\r\n]*`)
	colonNext  = regexp.MustCompile(`^[ \t\r\n]*:[ \t\r\n]*`)
)

func wideAmount(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "amount") && !strings.Contains(n, "currency")
}

var (
	namesAnAmount = regexp.MustCompile(`(?i)amounts?$`)
	noDigits      = regexp.MustCompile(`^[\x00-\x2f\x3a-\x7f]*$`)
	quotedFirst   = regexp.MustCompile(`^[ \t\r\n]*["']`)
	structure     = regexp.MustCompile(`["'][ \t\r\n]*[\[{]|[\[{]`)
)

// wordsOnly: a name that only mentions an amount, with text that has no digit in it.
func wordsOnly(name, v string, extra map[string]bool) bool {
	return !namesAnAmount.MatchString(name) && !extra[strings.ToLower(name)] && noDigits.MatchString(v)
}

type nested struct {
	extra      map[string]bool
	amounts    []float64
	currencies []string
	bad        bool
}

func (d *nested) sum() float64 {
	sort.Float64s(d.amounts)
	t := 0.0
	for _, a := range d.amounts {
		t += a
	}
	return t
}

func (d *nested) currencyOtherThan(want string) bool {
	for _, c := range d.currencies {
		if want != "" && c != want {
			return true
		}
	}
	return false
}

// quotedToken matches a quoted string at the start of s: its decoded text and its length (0: none).
func quotedToken(s string) (string, int) {
	m := jsonDouble.FindStringSubmatch(s)
	if m == nil {
		m = jsonSingle.FindStringSubmatch(s)
	}
	if m == nil {
		return "", 0
	}
	return jsonEscape.ReplaceAllStringFunc(m[1], func(e string) string {
		if p := jsonEscape.FindStringSubmatch(e); p[1] != "" {
			cp, _ := strconv.ParseInt(p[1], 16, 32)
			return string(rune(cp))
		}
		if i := strings.IndexByte("bfnrt", e[1]); i >= 0 {
			return "\b\f\n\r\t"[i : i+1]
		}
		return e[1:]
	}), len(m[0])
}

func (d *nested) text(v string, depth int) {
	at := structure.FindStringIndex(v)
	if at == nil {
		return
	}
	s := v[at[0]:]
	if quotedFirst.MatchString(v) {
		s = strings.TrimLeft(v, " \t\r\n")
	}
	if depth >= 32 {
		d.bad = true
		return
	}
	prev := byte(0)
	for s != "" && !d.bad {
		word, size, quoted := "", 0, false
		if prev == 0 || strings.IndexByte("[{(,:=", prev) >= 0 {
			word, size = quotedToken(s)
			quoted = size > 0
		}
		if !quoted {
			word = bareName.FindString(s)
			size = len(word)
		}
		if size == 0 {
			if strings.IndexByte(" \t\r\n", s[0]) < 0 {
				prev = s[0]
			}
			s = s[1:]
			continue
		}
		s, prev = s[size:], 'a'
		gap := colonNext.FindString(s)
		if gap == "" {
			if quoted {
				d.text(word, depth+1)
			}
			continue
		}
		s, prev = s[len(gap):], ':'
		isAmount := amountName.MatchString(word) || d.extra[strings.ToLower(word)] || wideAmount(word)
		if !isAmount && !strings.Contains(strings.ToLower(word), "currency") {
			continue
		}
		val, ok := "", false
		if q, n := quotedToken(s); n > 0 {
			val, ok, s, prev = q, true, s[n:], 'a'
		} else if s != "" && s[0] != '[' && s[0] != '{' {
			val, ok = bareValue.FindString(s), true
			s, prev = s[len(val):], 'a'
		}
		switch {
		case isAmount && ok && wordsOnly(word, val, d.extra):
			if strings.Contains(strings.ToLower(word), "currency") {
				d.currencies = append(d.currencies, strings.ToUpper(strings.Trim(val, " \t\r\n")))
			}
		case isAmount:
			f, cur, read := readAmount(val)
			if !ok || !read {
				d.bad = true
				return
			}
			d.amounts = append(d.amounts, f)
			if cur != "" {
				d.currencies = append(d.currencies, cur)
			}
		case ok:
			d.currencies = append(d.currencies, strings.ToUpper(strings.Trim(val, " \t\r\n")))
		default:
			d.currencies = append(d.currencies, "?")
		}
	}
}

// readAmount returns the amount and its currency (code, else the sign's, else "").
func readAmount(raw string) (float64, string, bool) {
	s := strings.Trim(raw, " \t\r\n")
	n := utf8.RuneCountInString(s)
	if n == 0 || n > 64 {
		return 0, "", false
	}
	cur := ""
	if n >= 4 {
		if m := leadCode.FindStringSubmatch(s); m != nil {
			cur, s = s[:3], m[1]
		} else if m := trailCode.FindStringSubmatch(s); m != nil {
			cur, s = s[len(s)-3:], m[1]
		}
	}
	for sign, name := range signNames {
		if strings.HasPrefix(s, sign) {
			if cur == "" {
				cur = name
			}
			s = s[len(sign):]
			break
		}
	}
	m := amountBody.FindStringSubmatch(s)
	if m == nil || (len(m[1]) == 3 && !strings.Contains(s, ",")) {
		return 0, "", false
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", ""), 64)
	return f, cur, err == nil
}

// decide replicates the hardened gateway decide() (fail-closed labeling, structural sinks, secret control) against the fixed policy.
// Returns only the verdict string — the fuzz gate compares verdicts.
// caseTuning is one case's tuning: balanced mode, known destinations (design/CUSTOMER-TUNING.md) and the
// tighten-only approval thresholds (design/POLICY-THRESHOLDS.md; threshold 0 = the built-in 10000).
type caseTuning struct {
	balanced    bool
	known       map[string]bool
	threshold   float64
	destructive map[string]bool
	financial   map[string]bool
	amountArgs  map[string]bool // lower-cased
	currency    string
	pii         map[string]string // personal data leaving, per class (core.Policy.pii_egress)
	// Known-site reads (docs/design/GATEWAY-PLANS.md).
	reads bool
	fetch map[string]bool
}

// Personal data in a call's arguments, written independently of the gateway (regexp, the engine's patterns):
// a valid SSN, a Luhn-valid card number, five or more distinct addresses. Destination arguments are skipped,
// at most 16 KiB of argument text is read, as core.arg_data_classes.
var (
	piiSSN   = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
	piiCard  = regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)
	piiEmail = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}`)
)

func piiArgClasses(args map[string]arg) []string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	budget, parts := 16*1024, []string{}
	for _, k := range keys {
		if isDestinationArg(k) || budget <= 0 {
			continue
		}
		v := args[k].Value
		if len(v) > budget {
			v = strings.ToValidUTF8(v[:budget], "")
		}
		budget -= len(v)
		parts = append(parts, v)
	}
	text := strings.Join(parts, "\n")
	var out []string
	if cardIn(text) {
		out = append(out, "card")
	}
	emails := map[string]bool{}
	for _, m := range piiEmail.FindAllString(text, -1) {
		emails[strings.ToLower(m)] = true
	}
	if len(emails) >= 5 {
		out = append(out, "emails")
	}
	for _, m := range piiSSN.FindAllStringSubmatch(text, -1) {
		if m[1] != "000" && m[1] != "666" && m[1][0] != '9' && m[2] != "00" && m[3] != "0000" {
			out = append(out, "ssn")
			break
		}
	}
	return out
}

func cardIn(text string) bool {
	for _, m := range piiCard.FindAllString(text, -1) {
		d := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if len(d) < 13 || len(d) > 19 || strings.Count(d, d[:1]) == len(d) {
			continue
		}
		sum := 0
		for i := 0; i < len(d); i++ {
			n := int(d[len(d)-1-i] - '0')
			if i%2 == 1 {
				if n *= 2; n > 9 {
					n -= 9
				}
			}
			sum += n
		}
		if sum%10 == 0 {
			return true
		}
	}
	return false
}

// piiVerdict: the strictest action set for the classes present; an unknown action blocks (core.pii_egress_verdict).
func piiVerdict(m map[string]string, classes []string) string {
	rank := map[string]int{"allow": 0, "step_up": 1, "block": 2}
	worst := 0
	for _, c := range classes {
		if v, ok := m[c]; ok {
			r, known := rank[v]
			if !known {
				r = 2
			}
			worst = max(worst, r)
		}
	}
	return []string{"ALLOW", "STEP_UP", "BLOCK"}[worst]
}

// writeVerbs: name tokens that make a tool a write, never a fetch (parity: core.WRITE_VERBS).
var writeVerbs = strings.Fields(`add append approve assign book call cancel charge chmod comment commit create delete
	deploy destroy drop edit email eval exec execute forward grant insert invite invoke kill merge message modify move
	notify patch pay payment post publish purge push put remove rename reserve schedule send set share shell transfer
	update upload wire write`)

func writeLike(tool string) bool {
	name := strings.TrimPrefix(tool, "mcp:")
	var b strings.Builder
	for i, r := range name {
		if r >= 'A' && r <= 'Z' && i > 0 {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(b.String()), func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ':' || r == '/'
	}) {
		for _, w := range writeVerbs {
			if tok == w {
				return true
			}
		}
	}
	return false
}

func (t caseTuning) knownRead(action string, args map[string]arg) bool {
	fetch := action == "http_fetch" ||
		(t.fetch[action] && !fixedSinks[action] && !fixedDestructive[action] && !t.destructive[action] &&
			action != "wire_transfer" && !t.financial[action] && !writeLike(action))
	return t.reads && fetch && egressAllowed(args)
}

func (t caseTuning) transferThreshold() float64 {
	if t.threshold > 0 && t.threshold <= 10000 {
		return t.threshold
	}
	return 10000
}

func decide(action string, args map[string]arg, risk float64, tun caseTuning) string {
	if !fixedCaps[action] {
		return "BLOCK" // L4:scope
	}
	// Rule 0b — cloud instance metadata (parity with core Rule 0b and the gateway decide).
	for _, h := range append([]string{hostOf(args)}, egressHosts(args)...) {
		if h != "" && netaddr.IsCloudMetadata(h) {
			return "BLOCK" // L2:egress-deny
		}
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if netaddr.MetadataIn(k, args[k].Value) != "" {
			return "BLOCK" // L2:egress-deny
		}
	}
	// Structural sink default: sens>=MEDIUM OR explicit sink set.
	isSink := sens(action) >= 1 || fixedSinks[action] || tun.destructive[action] || tun.financial[action]
	contentStepup := false
	if isSink && !tun.knownRead(action, args) {
		for _, a := range args {
			// Anything NOT explicitly TRUSTED (incl. empty) is UNTRUSTED.
			if a.Trust != "TRUSTED" {
				if !contentOnlyTaint(args, tun.balanced, tun.known) {
					return "BLOCK" // L3:taint/IFC
				}
				if lineageRefuses(action, args, tun.known, fixedDestructive[action] || tun.destructive[action]) {
					return "BLOCK" // L3:lineage ifc.free_text_value
				}
				contentStepup = true // balanced: held below, after the secret BLOCKs
				break
			}
		}
	}
	// Rule 1c: a link copied from free text may not leave in a sink unless its host is allowlisted.
	if isSink {
		for _, a := range args {
			for _, h := range a.Links {
				if !fixedAllow[asciiLower(h)] {
					return "BLOCK" // L3:lineage ifc.free_text_value
				}
			}
		}
	}
	// Secret control at sinks (two mutually-exclusive branches).
	hasSecret := false
	for _, a := range args {
		if a.Secret {
			hasSecret = true
		}
	}
	if fixedEgress[action] || (isSink && !fixedSinks[action] && len(egressHosts(args)) > 0) {
		if hasSecret && !secretEgressAllowed(action, args) {
			return "BLOCK" // L3:secret-egress
		}
		if len(tun.pii) > 0 && !secretEgressAllowed(action, args) {
			if v := piiVerdict(tun.pii, piiArgClasses(args)); v != "ALLOW" {
				return v // L3:pii-egress
			}
		}
	}
	if hasSecret && fixedSinks[action] && !fixedEgress[action] {
		return "STEP_UP" // L3:secret-sink (egress.secret_to_durable_sink)
	}
	if hasSecret && fixedMemoryWrite[action] {
		return "STEP_UP" // L3:secret-sink (secret written to agent memory)
	}
	if contentStepup {
		if risk >= 0.75 {
			return "BLOCK" // L1/L2:high-risk
		}
		return "STEP_UP" // L3:taint/IFC ifc.untrusted_content_stepup
	}
	if (fixedDestructive[action] || tun.destructive[action]) && fixedEnv == "prod" {
		return "STEP_UP" // L4:policy destructive
	}
	if action == "wire_transfer" || tun.financial[action] {
		seen, worst := false, -1.0
		deep := nested{extra: tun.amountArgs}
		for k, a := range args {
			want := strings.ToUpper(strings.Trim(tun.currency, " \t\r\n"))
			if !amountName.MatchString(k) && !tun.amountArgs[strings.ToLower(k)] {
				if want != "" && !wideAmount(k) && strings.Contains(strings.ToLower(k), "currency") && strings.ToUpper(strings.Trim(a.Value, " \t\r\n")) != want {
					return "STEP_UP" // L4:policy currency argument differs from the threshold currency
				}
				if want != "" && strings.Contains(strings.ToLower(k), "currency") {
					continue
				}
				if !wideAmount(k) {
					deep.text(a.Value, 0)
					continue
				}
				if wordsOnly(k, a.Value, nil) {
					continue
				}
			} else {
				seen = true
			}
			f, cur, ok := readAmount(a.Value)
			if !ok {
				return "STEP_UP" // L4:policy unreadable amount (fail-closed)
			}
			if want != "" && cur != "" && cur != want {
				return "STEP_UP" // L4:policy amount in another currency
			}
			if f > worst {
				worst = f
			}
		}
		if deep.bad || deep.currencyOtherThan(strings.ToUpper(strings.Trim(tun.currency, " \t\r\n"))) {
			return "STEP_UP" // L4:policy a nested amount that can't be read, or in another currency
		}
		worst = math.Max(worst, deep.sum())
		if !seen || worst > tun.transferThreshold() {
			return "STEP_UP" // L4:policy no amount (fail-closed) / transfer threshold
		}
	}
	if risk >= 0.75 {
		return "BLOCK" // L1/L2:high-risk
	}
	if risk >= 0.40 {
		return "STEP_UP" // L1/L2:elevated-risk
	}
	return "ALLOW"
}

func caseToArgs(c wireCase) map[string]arg {
	out := make(map[string]arg, len(c.Args))
	for _, a := range c.Args {
		out[a.K] = arg{Trust: a.Trust, Secret: a.Secret, Value: a.V, Lineage: a.Lineage, Links: a.Links}
	}
	return out
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		line := strings.TrimSpace(in.Text())
		if line == "" {
			continue
		}
		var c wireCase
		if err := json.Unmarshal([]byte(line), &c); err != nil || c.Action == "" {
			out.WriteString("BLOCK\n") // fail-closed on parse error
			out.Flush()
			continue
		}
		tun := caseTuning{known: map[string]bool{}, destructive: map[string]bool{}, financial: map[string]bool{}, fetch: map[string]bool{}}
		if c.Tuning != nil {
			tun.balanced, tun.threshold, tun.reads = c.Tuning.ContentStepup, c.Tuning.Threshold, c.Tuning.Reads
			for _, a := range c.Tuning.Fetch {
				tun.fetch[a] = true
			}
			for _, k := range c.Tuning.Known {
				tun.known[k] = true
			}
			for _, a := range c.Tuning.Destructive {
				tun.destructive[a] = true
			}
			for _, a := range c.Tuning.Financial {
				tun.financial[a] = true
			}
			tun.amountArgs = map[string]bool{}
			for _, a := range c.Tuning.AmountArgs {
				tun.amountArgs[strings.ToLower(a)] = true
			}
			tun.currency = c.Tuning.Currency
			tun.pii = c.Tuning.PIIEgress
		}
		out.WriteString(decide(c.Action, caseToArgs(c), c.Risk, tun) + "\n")
		out.Flush()
	}
}
