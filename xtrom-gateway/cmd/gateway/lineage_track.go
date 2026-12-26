// The gateway's own value lineage (docs/design/VALUE-LINEAGE.md): what the MCP proxy and the LLM guard can tell about
// where an untrusted argument came from, as the SDKs report it. Mirrors xtrom_sdk.session._TaintTracker.lineage:
//
//   - user: the value is in the user's request (the LLM guard sees it; the MCP proxy never does);
//   - delegated: it is in the output of a read whose arguments named something in the request (LLM guard);
//   - typed: it is a whole scalar field of a structured output (JSON);
//   - free: anything else copied from untrusted output, or unprovable.
//
// Free-text links: hosts of links in an argument that untrusted output carried and the request didn't.
// Bounded per session; eviction only ever makes a value "free".
package main

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	provTypedMax     = 4096     // typed field values kept per session
	provTypedLen     = 256      // longer field values are never typed
	provHostsMax     = 1024     // link hosts seen in outputs, per session
	provRequestMax   = 16 << 10 // request bytes kept
	provDelegatedMax = 64 << 10 // bytes of named-source output kept (lower-case)
	provLeavesMax    = 256      // scalar values read from one argument
	provShort        = 3        // shorter values are traced as whole words, never as substrings
)

type provenance struct {
	typed        map[string]bool
	typedQ       []string
	hosts        map[string]bool
	hostQ        []string
	request      string   // lower-case
	delegated    []string // lower-case outputs of named sources (FIFO)
	delegatedLen int
}

// record (caller holds the tracker lock): typed fields and link hosts of an untrusted output.
func (p *provenance) record(s string, named bool) {
	if p.typed == nil {
		p.typed, p.hosts = map[string]bool{}, map[string]bool{}
	}
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		var v any
		if json.Unmarshal([]byte(t), &v) == nil {
			for _, x := range provLeaves(v, provTypedMax) {
				x = strings.ToLower(strings.TrimSpace(x))
				if x == "" || len(x) > provTypedLen || p.typed[x] {
					continue
				}
				if len(p.typedQ) >= provTypedMax {
					delete(p.typed, p.typedQ[0])
					p.typedQ = p.typedQ[1:]
				}
				p.typed[x] = true
				p.typedQ = append(p.typedQ, x)
			}
		}
	}
	for _, h := range extractLinks(s) {
		if p.hosts[h] {
			continue
		}
		if len(p.hostQ) >= provHostsMax {
			delete(p.hosts, p.hostQ[0])
			p.hostQ = p.hostQ[1:]
		}
		p.hosts[h] = true
		p.hostQ = append(p.hostQ, h)
	}
	if named {
		low := strings.ToLower(s)
		if len(low) > provDelegatedMax {
			low = low[:provDelegatedMax]
		}
		p.delegated = append(p.delegated, low)
		p.delegatedLen += len(low)
		for p.delegatedLen > provDelegatedMax && len(p.delegated) > 1 {
			p.delegatedLen -= len(p.delegated[0])
			p.delegated = p.delegated[1:]
		}
	}
}

// setRequest records the user's own words for this session (the LLM guard).
func (t *Tracker) setRequest(s string) {
	low := strings.ToLower(s)
	if len(low) > provRequestMax {
		low = low[:provRequestMax]
	}
	t.mu.Lock()
	t.prov.request = low
	t.mu.Unlock()
}

// requestHas: v (lower-case) is in the request as a whole word: "1234" inside "1234 Elm Street" is not the user
// giving a password.
func requestHas(req, v string) bool { return wholeWord(req, v) }

// wholeWord: v occurs in text with no letter or digit on either side (runes decoded, not bytes).
func wholeWord(text, v string) bool {
	if v == "" {
		return false
	}
	for i := strings.Index(text, v); i >= 0; {
		before, after := ' ', ' '
		if i > 0 {
			before, _ = utf8.DecodeLastRuneInString(text[:i])
		}
		if i+len(v) < len(text) {
			after, _ = utf8.DecodeRuneInString(text[i+len(v):])
		}
		if !unicode.IsLetter(before) && !unicode.IsDigit(before) && !unicode.IsLetter(after) && !unicode.IsDigit(after) {
			return true
		}
		j := strings.Index(text[i+1:], v)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return false
}

// valueLineage: the least trusted lineage among the values in an untrusted argument (raw: as decoded).
func (t *Tracker) valueLineage(raw any) string {
	rank := map[string]int{"user": 0, "delegated": 1, "typed": 2, "free": 3}
	worst := ""
	leaves := provLeaves(raw, provLeavesMax+1)
	if len(leaves) > provLeavesMax {
		return "free" // more than we read: what we didn't read may be anything (fail closed)
	}
	seen, budget := make(map[string]bool, len(leaves)), newScanBudget()
	for _, leaf := range leaves {
		v := strings.ToLower(strings.TrimSpace(leaf))
		if v == "" || seen[v] {
			continue // a repeated value has the same lineage
		}
		seen[v] = true
		t.mu.Lock()
		lost, typed, req := t.lost, t.prov.typed[v], t.prov.request
		delegated := false
		for _, d := range t.prov.delegated {
			if (len(v) >= provShort && strings.Contains(d, v)) || (len(v) < provShort && wholeWord(d, v)) {
				delegated = true
				break
			}
		}
		t.mu.Unlock()
		if lost {
			return "free" // provenance was dropped: nothing is provably anything
		}
		found := t.derived(leaf, budget)
		if !found && !typed && !delegated {
			continue // not derived from untrusted output: no lineage to report for this value
		}
		lin := "free"
		switch {
		case req != "" && requestHas(req, v):
			lin = "user"
		case delegated:
			lin = "delegated"
		case typed:
			lin = "typed"
		}
		if worst == "" || rank[lin] > rank[worst] {
			worst = lin
		}
	}
	if worst == "" {
		return "free"
	}
	return worst
}

// freeLinks: hosts of links in s that untrusted output carried and the request didn't (the engine refuses those off
// the allowlist).
func (t *Tracker) freeLinks(s string) []string {
	hosts := extractLinks(s)
	if len(hosts) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, h := range hosts {
		if t.prov.hosts[h] && !strings.Contains(t.prov.request, h) {
			out = append(out, h)
		}
	}
	return out
}

// provLeaves: the scalar values in v (strings, numbers and booleans as text), at most max, depth-bounded.
func provLeaves(v any, max int) []string {
	var out []string
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if len(out) >= max || depth > 32 {
			return
		}
		switch y := x.(type) {
		case map[string]any: // in key order: a verdict never depends on map iteration
			keys := make([]string, 0, len(y))
			for k := range y {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(y[k], depth+1)
			}
		case []any:
			for _, z := range y {
				walk(z, depth+1)
			}
		case nil:
		default:
			out = append(out, stringify(y))
		}
	}
	walk(v, 0)
	return out
}
