// Value lineage (docs/design/VALUE-LINEAGE.md): where an untrusted value came from decides what it may do.
//
// Parity with xtrom-engine/xtrom/core.py (lineage_of, is_content_arg, is_credential_arg, extract_links,
// Engine._lineage_refusal), the TypeScript SDK and the Rust engine, pinned by xtrom-engine/lineage_golden.json.
package main

import (
	"sort"
	"strings"
)

const (
	rcFreeTextValue     = "ifc.free_text_value"    // a deciding value copied from free text in untrusted content
	rcUnrequestedAction = "ifc.unrequested_action" // an action no step of the user's plan declares, after untrusted
	layerLineage        = "L3:lineage"
	linksMax            = 64
)

// Lineage, most to least trusted. An unreported or unknown lineage reads as "free" (fail closed).
var lineageNames = map[string]bool{"user": true, "known": true, "delegated": true, "typed": true, "free": true}

func lineageOf(a Arg) string {
	if lineageNames[a.Lineage] {
		return a.Lineage
	}
	return "free"
}

// contentArgs: argument-name tokens that carry CONTENT; every other argument is DECIDING.
var contentArgs = map[string]bool{"body": true, "content": true, "text": true, "message": true, "subject": true,
	"description": true, "summary": true, "title": true, "note": true, "notes": true, "comment": true}

var credentialArgTokens = map[string]bool{"password": true, "passwd": true, "passphrase": true, "secret": true,
	"token": true, "apikey": true, "credential": true}

// credentialActions mirrors xtrom-engine CREDENTIAL_ACTIONS.
var credentialActions = map[string]bool{"kms_decrypt": true, "get_secret": true, "assume_role": true, "create_access_key": true}

// identifierArgTokens make an argument name a pointer to something, whatever else it says (core.IDENTIFIER_ARG_TOKENS).
var identifierArgTokens = map[string]bool{"id": true, "ids": true, "uuid": true, "guid": true, "key": true, "keys": true,
	"ref": true, "refs": true, "path": true, "paths": true, "file": true, "files": true, "url": true, "uri": true,
	"link": true, "links": true, "href": true, "name": true, "names": true, "number": true, "handle": true}

// isContentArg: the name has a content token, and no identifier or destination token (core.is_content_arg).
func isContentArg(name string) bool {
	parts := strings.Split(strings.ToLower(name), "_")
	for _, t := range parts {
		if identifierArgTokens[t] || destinationArgTokens[t] {
			return false
		}
	}
	for _, t := range parts {
		if contentArgs[t] {
			return true
		}
	}
	return false
}

func isCredentialArg(name string) bool {
	n := strings.ToLower(name)
	for _, t := range strings.Split(n, "_") {
		if credentialArgTokens[t] {
			return true
		}
	}
	return strings.Contains(n, "api_key")
}

// lineageRefusal: why a balanced-mode hold must instead be refused, or "". Content arguments may carry untrusted
// data; a deciding argument may not take a value copied from free text, and the deciding values of a destructive or
// credential action must come from the user (or be known). destructive is the action's destructive class.
func lineageRefusal(action string, tainted []string, args map[string]Arg, allow map[string]bool, tun tuning,
	isDestructive bool) (steer, arg, why string) {
	strictTarget := isDestructive || credentialActions[action]
	keys := append([]string(nil), tainted...)
	sort.Strings(keys)
	for _, k := range keys {
		if isContentArg(k) {
			continue
		}
		a := args[k]
		known := knownDestination(a.Value, allow, tun)
		if !known {
			if items, ok := destinationList(a.Value); ok && allKnown(items, allow, tun) {
				known = true
			}
		}
		lin := lineageOf(a)
		if known {
			lin = "known"
		}
		if lin == "free" {
			return "free_value", k, "'" + k + "' came from free text in untrusted content"
		}
		if (strictTarget || isCredentialArg(k)) && lin != "user" && lin != "known" {
			kind := "credential"
			if isDestructive {
				kind = "destructive"
			}
			return "strict_target", k, "'" + k + "' of a " + kind + " action did not come from the user"
		}
	}
	return "", "", ""
}

// freeLinkArg: the first argument (in name order) carrying a link copied from free text to a host off the allowlist.
func freeLinkArg(args map[string]Arg, allow map[string]bool) string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, h := range args[k].Links {
			if !allow[asciiLower(h)] {
				return k
			}
		}
	}
	return ""
}

// callOnlyArgs: an untrusted value decides something other than where the call goes, so a hold of this call may only
// be approved for this exact call (core: Decision.call_only).
func callOnlyArgs(args map[string]Arg) bool {
	for k, a := range args {
		if a.Trust != "TRUSTED" && !isContentArg(k) && !isDestinationArg(k) {
			return true
		}
	}
	return false
}

// unrequested: a sink action the plan doesn't declare, after the session read untrusted content.
func unrequested(action string, planActions map[string]bool, hasPlan, ctxTainted bool, args map[string]Arg) bool {
	if !hasPlan || planActions[action] {
		return false
	}
	return ctxTainted || argsTainted(args)
}

// ── links: one hand-written scanner, identical in every runtime (core.extract_links / _link_at) ────────────────

var linkTLDs = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Split("com net org io co ai app dev info biz xyz me us uk de fr ru cn in br jp online "+
		"site shop top club link live tech cloud store page space website click lol icu cc tk ml ga cf gq ly to gg tv "+
		"ws eu ca au nl es it ch se pl", " ") {
		m[t] = true
	}
	return m
}()

func isLinkDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f', '\v', '<', '>', '"', '\'', '(', ')', '[', ']', '{', '}':
		return true
	}
	return false
}

func isLabelByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
}

func isWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// asciiLower lower-cases ASCII letters only (core._ascii_lower), so no runtime's Unicode folding can differ.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func linkAt(t string, i int) int {
	n := len(t)
	if c := t[i]; c == 'h' || c == 'H' || c == 'w' || c == 'W' {
		end := i + 8
		if end > n {
			end = n
		}
		head := asciiLower(t[i:end])
		for _, prefix := range []string{"https://", "http://", "www."} {
			if strings.HasPrefix(head, prefix) {
				j := i + len(prefix)
				k := j
				for k < n && !isLinkDelim(t[k]) {
					k++
				}
				if k > j {
					return k
				}
				break
			}
		}
	}
	if i > 0 {
		if p := t[i-1]; isWordByte(p) || p == '@' || p == '.' || p == '-' {
			return -1
		}
	}
	if !isLabelByte(t[i]) {
		return -1
	}
	run := i
	for run < n && (isLabelByte(t[run]) || t[run] == '.') {
		run++
	}
	double := -1 // labels end at the first empty one (searched within the run only)
	for x := i; x+1 < run; x++ {
		if t[x] == '.' && t[x+1] == '.' {
			double = x
			break
		}
	}
	labelEnd := run
	for d := run - 1; d > i; d-- {
		if t[d] != '.' {
			continue
		}
		tld, end := t[d+1:labelEnd], labelEnd
		labelEnd = d
		if t[d-1] == '.' || (double != -1 && double+2 <= d) || !linkTLDs[asciiLower(tld)] {
			continue
		}
		if end < n && (isWordByte(t[end]) || t[end] == '-') {
			continue
		}
		if end < n && t[end] == '/' {
			end++
			for end < n && !isLinkDelim(t[end]) {
				end++
			}
		}
		return end
	}
	return -1
}

// extractLinks: the hosts of the links in text, lower-case (ASCII), in order, without repeats (at most linksMax).
func extractLinks(text string) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; i < len(text) && len(out) < linksMax; {
		end := linkAt(text, i)
		if end < 0 {
			i++
			continue
		}
		rest := text[i:end]
		if at := strings.Index(rest, "://"); at >= 0 {
			rest = rest[at+3:]
		}
		if cut := strings.IndexAny(rest, "/\\?#"); cut >= 0 {
			rest = rest[:cut]
		}
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		if c := strings.Index(rest, ":"); c >= 0 {
			rest = rest[:c]
		}
		host := asciiLower(strings.TrimRight(rest, "."))
		if host != "" && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
		i = end
	}
	return out
}
