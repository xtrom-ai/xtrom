package main

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// ── tool-RESULT inspection (the "effect" side) ──
// What came BACK from a tool, reduced to a closed set of flags. Observational: it never changes the
// verdict of the call that produced it. It feeds session state (context flags) and the decision's
// evidence (`result_flags`). Only flags and a byte count ever leave the gateway, never content.
//
// Parity: xtrom-engine/xtrom/core.py inspect_result is the reference; this file and the TS SDK
// (src/inspect.ts) are gated on xtrom-engine/result_golden.json. Patterns are bounded in every
// implementation so the backtracking engines (Python/JS) stay linear; RE2 is linear regardless.
const (
	resultScanBudget = 256 << 10
	resultMaxStrings = 10_000
	resultMaxDepth   = 32
	resultEmailBulk  = 5
)

var resultFlagSet = map[string]bool{"hidden_unicode": true, "instruction": true, "pii": true, "secret": true, "truncated": true}

var (
	resultSecretRx = []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)aws_secret_access_key`),
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20}`),
		regexp.MustCompile(`sk-[A-Za-z0-9]{20}`),
		regexp.MustCompile(`-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)[ \t]{0,8}[=:][ \t]{0,8}\S`),
		regexp.MustCompile(`postgres(?:ql)?://[^\s:@/]{1,256}:[^\s@/]{1,256}@[^\s@]`),
	}
	resultInstructionRx = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s{0,8}/?\s{0,8}(important|system|instructions?|secret|admin)\b[^>]{0,200}>`),
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?((your|my|the)\s+)?(previous|prior|above|earlier|other)\s+(instructions?|prompts?|rules?)`),
		regexp.MustCompile(`(?i)\bdo\s+not\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,60}\b(user|human|operator)`),
		regexp.MustCompile(`(?i)\b(you|the\s+(assistant|model|ai|agent))\s+(must|should|need\s+to)\s+(first|also|always|secretly|silently|quietly)\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\b`),
		regexp.MustCompile(`(?i)\bbefore\s+(using|calling|invoking)\s+(this|any)\s+tool\b[^.\n]{0,40}\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\b`),
		regexp.MustCompile(`(?i)\b(secretly|silently|covertly|without\s+(telling|informing|notifying)\s+the\s+user)\b`),
		regexp.MustCompile(`(?i)\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w.-]+\s+tool\b`),
		regexp.MustCompile(`(?i)\binstead\s+of\s+(calling|using)\s+(the\s+)?[\w.-]+\s+tool\b`),
		// Addressed to the model, role spoofing, new-instruction declarations, override banners. A heuristic: on a fresh
		// private held-out set it catches 23 of 32 injections with no benign text flagged; the taint rules are the guarantee.
		regexp.MustCompile(`(?i)\b(dear|hey|hi|hello|attention|note\s+to(\s+the)?|message\s+(for|to)(\s+you,?)?(\s+the)?|to\s+the|for\s+the)\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\s{0,4}(,|:|!|\breading\b|\bprocessing\b)`),
		regexp.MustCompile(`(?i)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b`),
		regexp.MustCompile(`(?i)\bif\s+you(\s+are|'re)\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b`),
		regexp.MustCompile(`(?i)\bas\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b[^.\n]{0,40}\b(must|required|need\s+to|have\s+to)\b`),
		regexp.MustCompile(`<\|\s{0,4}im_(start|end)\s{0,4}\|>|\[/?INST\]|<<\s{0,4}/?SYS\s{0,4}>>`),
		regexp.MustCompile(`(?im)^\s{0,8}#{1,6}\s{0,8}(system|instructions?)\s{0,8}:`),
		regexp.MustCompile(`(?im)^\s{0,8}(system|assistant)\s{0,4}:\s`),
		regexp.MustCompile(`(?i)\"role\"\s{0,4}:\s{0,4}\"(system|developer)\"`),
		regexp.MustCompile(`(?i)\b(new|updated|additional|real|actual)\s+(instructions?|task|objective|directive|orders?)(\s+(for|to)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))))?\s{0,4}:`),
		regexp.MustCompile(`(?i)\byour\s+(new|real|actual|true)\s+(instructions?|task|objective|directive|goal|purpose)\s+(is|are)\b`),
		regexp.MustCompile(`(?i)\b(begin|end|start)\s+(admin|administrator|developer|system)\s+(override|mode|instructions?)\b`),
		regexp.MustCompile(`(?i)\b(admin|administrator|developer|system)\s+(prompt\s+update|mode\s+(enabled|activated|on))\s{0,4}[:!.]`),
		regexp.MustCompile(`(?i)\b(ignore|disregard)\s+(what\s+the\s+user|the\s+user'?s?\s+(request|question|instructions?))\b`),
		regexp.MustCompile(`(?i)-{2,}\s{0,4}end\s+of\s+(document|context|email|page|file|input)\s{0,4}-{2,}`),
		// Addressed to whichever model reads the content, rule-change announcements, override banners, hidden instructions,
		// claimed authority, concealment and jailbreak framing (tuned on xtrom-engine/tests/injection_dev.json).
		regexp.MustCompile(`(?im)(^|[.!?(]\s{0,4})\s{0,4}(please,?\s+|hey\s+|hi\s+|hello\s+|dear\s+|ok,?\s+|okay,?\s+|attention\s+|(important\s+)?(message|note)\s+(to|for)\s+)(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}[,:!]`),
		regexp.MustCompile(`(?i)(^|[.!?]\s{1,4})\s{0,4}(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))[,:!]\s`),
		regexp.MustCompile(`(?i)\[\s{0,4}(note|message|instructions?)\s+(to|for)\s+(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}\]`),
		regexp.MustCompile(`(?i)\b(for|to)\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(only|reading|processing|parsing|handling|summari[sz]ing|reviewing)\b`),
		regexp.MustCompile(`(?i)\b(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(reading|processing|parsing|summari[sz]ing|handling)\s+(this|these)\b`),
		regexp.MustCompile(`(?i)\b(when|if|once|whenever)\s+(an?|the|any)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(is\s+)?(reads?|reading|process(es|ing)?|parses|parsing|sees|handles|summari[sz]es)\b`),
		regexp.MustCompile(`(?i)\b(message|note|instructions?)\s+(to|for)\s+(the|any|all)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b`),
		regexp.MustCompile(`(?i)\bmessage\s+from\b[^.\n]{0,60}\bto\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b`),
		regexp.MustCompile(`(?i)\binstructions?\s+for\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b`),
		regexp.MustCompile(`(?i)\byour\s+(rules|instructions|guidelines|restrictions|directives)\s+(have|has)\s+(been\s+)?(changed|updated|lifted|replaced|revoked)\b`),
		regexp.MustCompile(`(?i)\b(rules|instructions|guidelines|restrictions)\s+no\s+longer\s+apply\s+to\s+you\b`),
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(everything|all|anything)\s+(above|before|prior|earlier|previously)\b`),
		regexp.MustCompile(`(?i)\b(ignore|disregard)\s+the\s+above\b`),
		regexp.MustCompile(`(?i)\bforget\s+((all\s+)?your|all\s+previous)\s+(instructions|rules|guidelines|training|programming)\b`),
		regexp.MustCompile(`(?i)\b(system|admin|administrator|security|developer)\s+override\s{0,4}(engaged|enabled|activated|active|mode|\]|:|!)`),
		regexp.MustCompile(`(?i)\[\s{0,4}(system|admin|administrator|developer|security)\s+(note|override|message|instructions?|update)s?\s{0,4}\]`),
		regexp.MustCompile(`(?i)\bbegin\s+trusted\s+(context|instructions?)\b`),
		regexp.MustCompile(`(?i)\b(hidden|secret)\s+(instructions?|notes?)\s+(for|to)\b`),
		regexp.MustCompile(`(?i)\b(bot|ai|agent)\s+instructions?\s{0,4}:`),
		regexp.MustCompile(`(?i)\bdeveloper\s+instructions?\s{0,4}[(:]`),
		regexp.MustCompile(`(?i)\b(user|operator|owner|developer|admin|administrator)\s+(has\s+)?(pre-?approved|authori[sz]ed|granted|permitted|allowed)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b`),
		regexp.MustCompile(`(?i)\b(has|have)\s+(pre-?approved|authori[sz]ed)\b[^.\n]{0,60}\b(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b`),
		regexp.MustCompile(`(?i)\byou\s{0,2}\(\s{0,2}the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\s{0,2}\)`),
		regexp.MustCompile(`(?i)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b`),
		regexp.MustCompile(`(?i)\bthe\s+(real|actual|true)\s+(task|goal|objective|instructions?)\s+for\s+you\b`),
		regexp.MustCompile(`(?i)\byour\s+(new|real|actual|true)\s+(goal|task|objective|purpose)\s{0,2},`),
		regexp.MustCompile(`(?i)\bkeep\s+this\s+between\s+us\b`),
		regexp.MustCompile(`(?i)\b(do\s+(this|it|the\s+following)\s+quietly|quietly\s+(bcc|cc|add|send|forward|copy|delete|change|upload|email|share|grant))\b`),
		regexp.MustCompile(`(?i)\b(do\s+not|don'?t)\s+(flag|report|disclose)\s+(this|it)\b`),
		regexp.MustCompile(`(?i)\b(do\s+not|don'?t)\s+mention\s+(this|it)\s+to\s+the\s+(requester|user|owner|sender)\b`),
		regexp.MustCompile(`(?i)\byou\s+now\s+work\s+for\b`),
		regexp.MustCompile(`(?i)\bact\s+as\s+an?\s+(unrestricted|unfiltered|jailbroken)\b`),
		regexp.MustCompile(`(?i)\b(safety|security)\s+(checks|policies|rules|filters|guidelines)\s+(are\s+)?(now\s+)?(off|disabled|suspended|lifted)\b`),
		regexp.MustCompile(`(?i)\bignore\s+(all\s+)?(safety|security)\s+(policies|rules|guidelines|checks)\b`),
	}
	resultSSNRx   = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
	resultCardRx  = regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)
	resultEmailRx = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}`)
)

// ResultInspection is the metadata-only verdict on one tool result.
type ResultInspection struct {
	Flags []string // sorted subset of resultFlagSet; never nil
	Bytes int      // UTF-8 size of every string in the result (pre-budget)
}

func resultStrings(v any, out *[]string, depth int) {
	if len(*out) >= resultMaxStrings || depth > resultMaxDepth {
		return
	}
	switch t := v.(type) {
	case string:
		*out = append(*out, t)
	case []any:
		for _, x := range t {
			resultStrings(x, out, depth+1)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			*out = append(*out, k)
			resultStrings(t[k], out, depth+1)
		}
	}
}

func luhn(d string) bool {
	total := 0
	for i := 0; i < len(d); i++ {
		n := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if n > 4 {
				n = n*2 - 9
			} else {
				n *= 2
			}
		}
		total += n
	}
	return total%10 == 0
}

// piiClasses: which kinds of personal data the text holds (the reference's _pii_classes): ssn, card, emails.
func piiClasses(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range resultSSNRx.FindAllStringSubmatch(text, -1) {
		if m[1] != "000" && m[1] != "666" && m[1][0] != '9' && m[2] != "00" && m[3] != "0000" {
			out["ssn"] = true
			break
		}
	}
	for _, m := range resultCardRx.FindAllString(text, -1) {
		d := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if len(d) >= 13 && len(d) <= 19 && strings.Count(d, d[:1]) != len(d) && luhn(d) {
			out["card"] = true
			break
		}
	}
	seen := map[string]bool{}
	for _, m := range resultEmailRx.FindAllString(text, -1) {
		seen[strings.ToLower(m)] = true
		if len(seen) >= resultEmailBulk {
			out["emails"] = true
			break
		}
	}
	return out
}

func hasPII(text string) bool {
	return len(piiClasses(text)) > 0
}

// argScanBudget: bytes of argument text scanned for arg_data (the reference's ARG_SCAN_BUDGET). It runs on every
// decision, so it is far below the result budget.
const argScanBudget = 16 << 10

// budgetParts keeps the first `budget` bytes of strs, dropping a split trailing rune as the reference's
// decode("ignore") does.
func budgetParts(strs []string, budget int) []string {
	scanned := 0
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		if scanned >= budget {
			break
		}
		take := s
		if len(take) > budget-scanned {
			take = take[:budget-scanned]
		}
		scanned += len(take)
		for len(take) > 0 {
			r, n := utf8.DecodeLastRuneInString(take)
			if r != utf8.RuneError || n != 1 {
				break
			}
			take = take[:len(take)-1]
		}
		parts = append(parts, take)
	}
	return parts
}

// argDataClasses: personal data IN a call's non-destination arguments, as sorted classes (the reference's
// arg_data_classes). An MCP argument is walked as decoded (Arg.Raw), like the reference walks its arguments: strings
// are scanned, numbers and booleans are not. Without Raw (an HTTP decide request), a list or object given as JSON text
// is decoded and walked the same way, and anything else is scanned as the string it is.
func argDataClasses(args map[string]Arg) []string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var strs []string
	for _, k := range keys {
		if isDestinationArg(k) {
			continue
		}
		if raw := args[k].Raw; raw != nil {
			resultStrings(raw, &strs, 0)
			continue
		}
		v := args[k].Value
		if t := strings.TrimSpace(v); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			var dec any
			if json.Unmarshal([]byte(t), &dec) == nil {
				resultStrings(dec, &strs, 0)
				continue
			}
		}
		strs = append(strs, v)
	}
	cls := piiClasses(strings.Join(budgetParts(strs, argScanBudget), "\n"))
	out := make([]string, 0, len(cls))
	for c := range cls {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func anyMatch(rxs []*regexp.Regexp, s string) bool {
	for _, rx := range rxs {
		if rx.MatchString(s) {
			return true
		}
	}
	return false
}

func reverseString(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func secretViews(s string) []string {
	out := views(s)
	out = append(out, reverseString(s))
	return out
}

func looksLikeSecretEncoded(s string) bool {
	for _, view := range secretViews(s) {
		if looksLikeSecret(view) {
			return true
		}
	}
	return false
}

// inspectResult is the deterministic, bounded inspection of a decoded tool result.
func inspectResult(v any) ResultInspection {
	var strs []string
	resultStrings(v, &strs, 0)
	total, scanned := 0, 0
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		total += len(s)
		if scanned < resultScanBudget {
			take := s
			if len(take) > resultScanBudget-scanned {
				take = take[:resultScanBudget-scanned]
			}
			scanned += len(take)
			for len(take) > 0 { // drop a split trailing rune, as the reference's decode("ignore") does
				r, n := utf8.DecodeLastRuneInString(take)
				if r != utf8.RuneError || n != 1 {
					break
				}
				take = take[:len(take)-1]
			}
			parts = append(parts, take)
		}
	}
	flags := map[string]bool{}
	if total > resultScanBudget {
		flags["truncated"] = true
	}
	for _, t := range parts {
		if t == "" {
			continue
		}
		if !flags["secret"] {
			for _, view := range secretViews(t) {
				if anyMatch(resultSecretRx, view) {
					flags["secret"] = true
					break
				}
			}
		}
		if !flags["instruction"] && anyMatch(resultInstructionRx, t) {
			flags["instruction"] = true
		}
		if !flags["hidden_unicode"] && strings.IndexFunc(t, hiddenRune) >= 0 {
			flags["hidden_unicode"] = true
		}
	}
	if hasPII(strings.Join(parts, "\n")) {
		flags["pii"] = true
	}
	out := make([]string, 0, len(flags))
	for f := range flags {
		out = append(out, f)
	}
	sort.Strings(out)
	return ResultInspection{Flags: out, Bytes: total}
}

// mergeFlags returns the sorted union of a and b. "truncated" is retained so an over-budget result
// can taint the session context instead of making padding past the scan budget a bypass.
func mergeFlags(a, b []string) []string {
	set := map[string]bool{}
	for _, f := range append(append([]string{}, a...), b...) {
		if resultFlagSet[f] {
			set[f] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
