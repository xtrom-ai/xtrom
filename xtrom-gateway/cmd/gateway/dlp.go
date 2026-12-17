package main

// Data protection on the way to the model (docs/design/PROMPT-DLP.md). Before an LLM gateway sends a prompt to the
// model provider, the guard (guard.go) scans its messages for secrets, personal data and the customer's own
// dictionary terms, and per class the agent's signed policy chooses allow, mask or block:
//
//	secrets  cloud keys, tokens, private keys, credentials in URLs, a password/key assignment whose value looks secret
//	card     a Luhn-valid number of 13–19 digits       ssn    a valid US SSN (###-##-####)
//	emails   an email address                          phone  an international (+…) or North American number
//	iban     an IBAN of its country's length whose mod-97 check passes
//	<name>   a term from the policy's dictionary <name> (literal, any case, whole words; never a customer regex)
//
// Mask replaces each value with a stable placeholder ([CARD-1]; the same value gets the same number within a call),
// so the model can still reason about it while the provider never sees it. Values never leave this process: a
// decision records classes and counts only. Secrets are blocked when the policy says nothing (the founder default);
// every other class is allowed unless the policy chooses.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// dlpClasses are the built-in classes, in the order overlaps are resolved (the earlier wins a contested span).
var dlpClasses = []string{"secrets", "iban", "card", "ssn", "phone", "emails"}

// dlpActions in increasing strictness.
var dlpActions = map[string]int{"allow": 0, "mask": 1, "block": 2}

const (
	dlpMaxDictionaries = 20
	dlpMaxTerms        = 2000 // across every dictionary
	dlpMaxTermLen      = 64
)

var (
	dlpNameRx = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// Secrets that are unambiguous on sight (prompts are prose: the generic "token: …" rule would fire on sentences).
	dlpSecretRx = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)aws_secret_access_key\s*[=:]\s*\S+`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`),
		regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:[^\s/@]+@[^\s]+`),
	}
	// A password/key assignment: the value (group 2) is a secret only if it looks like one.
	dlpAssignRx    = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\s*[=:]\s*["']?([^\s"',;]{8,})`)
	dlpIBANStartRx = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}`)
	dlpIntlRx      = regexp.MustCompile(`\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,6}`)
	dlpNANPRx      = regexp.MustCompile(`\(?\b[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}\b`)
)

// ibanLength is each IBAN country's length (ISO 13616 registry).
var ibanLength = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "BY": 28,
	"CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
	"FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
	"IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20,
	"LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
	"NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SD": 18,
	"SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22,
	"VG": 24, "XK": 20,
}

// ibanSpan: where an IBAN starting at i ends (0 when none does). It takes exactly the country's length of letters
// and digits, allowing single spaces between them (printed groups of four), ends on a word boundary, and must pass
// the check. Reading the length from the country keeps a following word ("… 32 today") out of the candidate.
func ibanSpan(text string, i int) int {
	n := ibanLength[strings.ToUpper(text[i:i+2])]
	if n == 0 {
		return 0
	}
	got, j := 0, i
	for j < len(text) && got < n {
		c := text[j]
		switch {
		case (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			got++
			j++
		case c == ' ' && got > 0 && j+1 < len(text) && text[j+1] != ' ':
			j++
		default:
			return 0
		}
	}
	if got != n || (j < len(text) && wordByte(text[j])) || !ibanValid(text[i:j]) {
		return 0
	}
	return j
}

// ibanValid: the country's length and the mod-97 check (ISO 7064).
func ibanValid(raw string) bool {
	s := strings.ToUpper(strings.ReplaceAll(raw, " ", ""))
	if len(s) < 15 || ibanLength[s[:2]] != len(s) {
		return false
	}
	r := 0
	for _, c := range s[4:] + s[:4] {
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'A' && c <= 'Z':
			v = int(c-'A') + 10
		default:
			return false
		}
		if v >= 10 {
			r = (r*100 + v) % 97
		} else {
			r = (r*10 + v) % 97
		}
	}
	return r == 1
}

// dlpDictionary is one named list of the customer's terms, compiled once when the policy loads.
type dlpDictionary struct {
	Name   string
	Action string
	rx     *regexp.Regexp // the terms, literal (QuoteMeta), any case; word boundaries are checked per match
}

// compileDictionaries validates the policy's dictionaries and compiles them. Bounded so a policy can't make the scan
// slow: at most 20 dictionaries, 2000 terms, 64 characters a term; each term starts and ends with a letter or digit.
func compileDictionaries(raw []policyDictionary) ([]dlpDictionary, error) {
	if len(raw) > dlpMaxDictionaries {
		return nil, fmt.Errorf("dlp_dictionaries: at most %d", dlpMaxDictionaries)
	}
	total := 0
	seen := map[string]bool{}
	out := make([]dlpDictionary, 0, len(raw))
	for _, d := range raw {
		if !dlpNameRx.MatchString(d.Name) || seen[d.Name] || isBuiltinDLPClass(d.Name) {
			return nil, fmt.Errorf("dlp_dictionaries: bad or repeated name %q", d.Name)
		}
		seen[d.Name] = true
		if _, ok := dlpActions[d.Action]; !ok {
			return nil, fmt.Errorf("dlp_dictionaries %s: action must be allow, mask or block", d.Name)
		}
		var parts []string
		for _, t := range d.Terms {
			t = strings.TrimSpace(t)
			r0, _ := utf8.DecodeRuneInString(t)
			rn, _ := utf8.DecodeLastRuneInString(t)
			if utf8.RuneCountInString(t) < 2 || len(t) > dlpMaxTermLen || !wordRune(r0) || !wordRune(rn) {
				return nil, fmt.Errorf("dlp_dictionaries %s: a term must be 2–%d characters, starting and ending with a letter or digit", d.Name, dlpMaxTermLen)
			}
			parts = append(parts, regexp.QuoteMeta(t))
		}
		total += len(parts)
		if total > dlpMaxTerms {
			return nil, fmt.Errorf("dlp_dictionaries: at most %d terms in all", dlpMaxTerms)
		}
		if len(parts) == 0 {
			continue
		}
		// Longest first, so "Project Apollo" wins over "Apollo" at the same position.
		sort.SliceStable(parts, func(i, j int) bool { return len(parts[i]) > len(parts[j]) })
		out = append(out, dlpDictionary{Name: d.Name, Action: d.Action, rx: regexp.MustCompile(`(?i)(?:` + strings.Join(parts, "|") + `)`)})
	}
	return out, nil
}

func isBuiltinDLPClass(name string) bool {
	for _, c := range dlpClasses {
		if c == name {
			return true
		}
	}
	return false
}

func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// dlpSpan is one value found in a text.
type dlpSpan struct {
	start, end int
	class      string
}

// dlpFind returns the values in text, non-overlapping, earliest first; an overlap goes to the stricter-ranked class
// (dlpClasses order, then dictionaries in policy order).
// The whole text is scanned: the guard's request body is already capped (maxUpstreamBody), and every matcher is
// linear (RE2, literal terms), so there is no unscanned tail a value could be padded into.
func dlpFind(text string, dicts []dlpDictionary) []dlpSpan {
	var found []dlpSpan
	add := func(class string, s, e int) { found = append(found, dlpSpan{s, e, class}) }
	for _, rx := range dlpSecretRx {
		for _, m := range rx.FindAllStringIndex(text, -1) {
			add("secrets", m[0], m[1])
		}
	}
	for _, m := range dlpAssignRx.FindAllStringSubmatchIndex(text, -1) {
		if v := text[m[4]:m[5]]; looksLikeSecret(v) || (charClasses(v) >= 3 && strings.ContainsAny(v, "0123456789")) {
			add("secrets", m[4], m[5])
		}
	}
	for _, m := range dlpIBANStartRx.FindAllStringIndex(text, -1) {
		if end := ibanSpan(text, m[0]); end > 0 {
			add("iban", m[0], end)
		}
	}
	for _, m := range resultCardRx.FindAllStringIndex(text, -1) {
		d := strings.NewReplacer(" ", "", "-", "").Replace(text[m[0]:m[1]])
		if len(d) >= 13 && len(d) <= 19 && strings.Count(d, d[:1]) != len(d) && luhn(d) {
			add("card", m[0], m[1])
		}
	}
	for _, m := range resultSSNRx.FindAllStringSubmatchIndex(text, -1) {
		a, g, s := text[m[2]:m[3]], text[m[4]:m[5]], text[m[6]:m[7]]
		if a != "000" && a != "666" && a[0] != '9' && g != "00" && s != "0000" {
			add("ssn", m[0], m[1])
		}
	}
	for _, m := range dlpIntlRx.FindAllStringIndex(text, -1) {
		if m[0] > 0 && (wordByte(text[m[0]-1]) || text[m[0]-1] == '+') {
			continue
		}
		if n := digitCount(text[m[0]:m[1]]); n >= 8 && n <= 15 {
			add("phone", m[0], m[1])
		}
	}
	for _, m := range dlpNANPRx.FindAllStringIndex(text, -1) {
		add("phone", m[0], m[1])
	}
	for _, m := range resultEmailRx.FindAllStringIndex(text, -1) {
		add("emails", m[0], m[1])
	}
	for _, d := range dicts {
		for _, m := range d.rx.FindAllStringIndex(text, -1) {
			if boundaryBefore(text, m[0]) && boundaryAfter(text, m[1]) {
				add(d.Name, m[0], m[1])
			}
		}
	}
	rank := map[string]int{}
	for i, c := range dlpClasses {
		rank[c] = i
	}
	for i, d := range dicts {
		rank[d.Name] = len(dlpClasses) + i
	}
	sort.SliceStable(found, func(i, j int) bool {
		if rank[found[i].class] != rank[found[j].class] {
			return rank[found[i].class] < rank[found[j].class]
		}
		return found[i].start < found[j].start
	})
	var kept []dlpSpan
	for _, f := range found { // claim spans by rank; a lower-ranked overlap is dropped
		clash := false
		for _, k := range kept {
			if f.start < k.end && k.start < f.end {
				clash = true
				break
			}
		}
		if !clash {
			kept = append(kept, f)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].start < kept[j].start })
	return kept
}

func wordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func digitCount(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}

func boundaryBefore(s string, i int) bool {
	if i == 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return !wordRune(r) && r != '_'
}

func boundaryAfter(s string, i int) bool {
	if i >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[i:])
	return !wordRune(r) && r != '_'
}

// dlpPolicy is what the agent's signed policy says about prompts: an action per class, and its dictionaries.
type dlpPolicy struct {
	classes map[string]string // built-in class → allow | mask | block (secrets default block, others allow)
	dicts   []dlpDictionary
}

// action is the policy's action for a class; secrets are blocked unless the policy chooses otherwise.
func (p dlpPolicy) action(class string) string {
	if a, ok := p.classes[class]; ok {
		return a
	}
	for _, d := range p.dicts {
		if d.Name == class {
			return d.Action
		}
	}
	if class == "secrets" {
		return "block"
	}
	return "allow"
}

// dlpResult is what scanning a prompt found and did.
type dlpResult struct {
	verdict string         // allow | mask | block
	found   map[string]int // class → values found
	masked  map[string]int // class → values masked
	blockBy []string       // classes that block, sorted
}

// dlpScan judges a prompt's texts under p and returns them masked where p says mask (unchanged otherwise).
// Placeholders are numbered per class across all texts, the same value keeping its number.
func dlpScan(texts []string, p dlpPolicy) ([]string, dlpResult) {
	res := dlpResult{verdict: "allow", found: map[string]int{}, masked: map[string]int{}}
	numbers := map[string]map[string]int{} // class → value → placeholder number
	out := make([]string, len(texts))
	block := map[string]bool{}
	for i, t := range texts {
		spans := dlpFind(t, p.dicts)
		if len(spans) == 0 {
			out[i] = t
			continue
		}
		var b strings.Builder
		last := 0
		for _, s := range spans {
			res.found[s.class]++
			switch p.action(s.class) {
			case "block":
				block[s.class] = true
			case "mask":
				if numbers[s.class] == nil {
					numbers[s.class] = map[string]int{}
				}
				v := t[s.start:s.end]
				n, ok := numbers[s.class][v]
				if !ok {
					n = len(numbers[s.class]) + 1
					numbers[s.class][v] = n
				}
				b.WriteString(t[last:s.start])
				b.WriteString("[" + strings.ToUpper(dlpPlaceholder(s.class)) + "-" + strconv.Itoa(n) + "]")
				last = s.end
				res.masked[s.class]++
			}
		}
		b.WriteString(t[last:])
		out[i] = b.String()
	}
	for c := range block {
		res.blockBy = append(res.blockBy, c)
	}
	sort.Strings(res.blockBy)
	switch {
	case len(res.blockBy) > 0:
		res.verdict = "block"
	case len(res.masked) > 0:
		res.verdict = "mask"
	}
	return out, res
}

func dlpPlaceholder(class string) string {
	switch class {
	case "secrets":
		return "secret"
	case "emails":
		return "email"
	}
	return class
}

// dlpCounts renders class counts for a reason line: "card ×2, secrets ×1".
func dlpCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s ×%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// policyDictionary is one dictionary as the signed policy carries it.
type policyDictionary struct {
	Name   string   `json:"name"`
	Action string   `json:"action"`
	Terms  []string `json:"terms"`
}

// untrustedUser modes (untrusted_user_content): off (the user's own words), after_first (every user message after the
// first, where retrieval apps put context), marked (only what the app marks: a user message named "retrieval", or
// text inside <untrusted>…</untrusted>). An unknown value reads as after_first (more is untrusted, never less).
func normalizeUntrustedUser(v string) string {
	switch v {
	case "", "off":
		return ""
	case "after_first", "marked":
		return v
	}
	return "after_first"
}

// standaloneDLPTuning reads XTROM_PROMPT_DLP ({"card":"mask",…}), XTROM_DLP_DICTIONARIES ([{name,action,terms}]) and
// XTROM_UNTRUSTED_USER_CONTENT for a gateway without a control plane. nil when none is set.
func standaloneDLPTuning(getenv func(string, string) string) (*tuning, error) {
	rawDLP, rawDicts, user := getenv("XTROM_PROMPT_DLP", ""), getenv("XTROM_DLP_DICTIONARIES", ""), getenv("XTROM_UNTRUSTED_USER_CONTENT", "")
	if rawDLP == "" && rawDicts == "" && user == "" {
		return nil, nil
	}
	var classes map[string]string
	if rawDLP != "" {
		if err := json.Unmarshal([]byte(rawDLP), &classes); err != nil {
			return nil, fmt.Errorf("XTROM_PROMPT_DLP: %v", err)
		}
	}
	var raw []policyDictionary
	if rawDicts != "" {
		if err := json.Unmarshal([]byte(rawDicts), &raw); err != nil {
			return nil, fmt.Errorf("XTROM_DLP_DICTIONARIES: %v", err)
		}
	}
	dicts, err := compileDictionaries(raw)
	if err != nil {
		return nil, fmt.Errorf("XTROM_DLP_DICTIONARIES: %v", err)
	}
	t := &tuning{dlp: dlpPolicy{classes: map[string]string{}, dicts: dicts}, untrustedUser: normalizeUntrustedUser(user)}
	for k, v := range classes {
		if !isBuiltinDLPClass(k) {
			return nil, fmt.Errorf("XTROM_PROMPT_DLP: unknown class %q (classes: %s)", k, strings.Join(dlpClasses, ", "))
		}
		if _, ok := dlpActions[v]; !ok {
			return nil, fmt.Errorf("XTROM_PROMPT_DLP %s: action must be allow, mask or block", k)
		}
		t.dlp.classes[k] = v
	}
	return t, nil
}
