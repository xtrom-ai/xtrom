// Cross-call taint index for the MCP proxy.
//
// Every tool-call RESULT is untrusted. A later tools/call whose arguments carry any of that content
// is tainted with the result's origin ("mcp:<tool>"). Exact substring matching is trivially evaded
// (copy a fragment and wrap it in your own words, base64 it, swap in homoglyphs / zero-width
// characters, change case), so matching here is:
//
//   - canonical:   NFKC-ish fold (fullwidth→ASCII, common Cyrillic/Greek confusables→Latin),
//     lowercase, drop format (zero-width / bidi) runes, keep only letters + digits;
//   - decoded:     each value is also checked through URL-, base64- and hex-decoded views (3 levels);
//   - fragmentary: MOSS-style winnowing fingerprints. Any shared canonical run of at least
//     taintGuarantee chars between an output and an argument is GUARANTEED to share a
//     fingerprint, however the rest of the argument is padded or reordered;
//   - short-value aware: a short output contained in an argument, a short argument contained
//     in an output, and an argument's destination host seen in an output all taint;
//   - exact for the shortest values: a value too short to canonicalise safely (an amount, an id, a name) taints
//     when an output contains it verbatim, case-folded, as the SDKs judge every value (the derive vectors in
//     xtrom-engine/lineage_golden.json). "98.70" canonicalises to "9870", which would match unrelated digits, so
//     those values are compared as written.
//
// Memory is bounded per session (FIFO eviction of the oldest fingerprints / text) and sessions are
// bounded by an LRU with an idle TTL, so a hostile upstream returning 16 MiB results cannot grow
// the gateway without limit. Eviction prefers recency: injected instructions act on the next few
// calls, not hours later.
package main

import (
	"bytes"
	"container/list"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	taintK           = 16                  // canonical chars per k-gram
	taintW           = 8                   // winnowing window (k-grams)
	taintGuarantee   = taintK + taintW - 1 // shared run that always yields a shared fingerprint
	taintShortMin    = 8                   // canonical length below which containment is too noisy
	taintMaxPerRec   = 1 << 20             // canonical bytes indexed per result (head)
	taintMaxFP       = 16384               // fingerprints per session
	taintMaxFPPerRec = taintMaxFP / 8      // ≈ fingerprints one result may contribute
	taintTextPerRec  = 4 << 10             // canonical head AND tail bytes kept per result
	taintMaxTombs    = 1 << 16             // remembered capacity-evicted session ids
	taintMaxText     = 64 << 10            // canonical text kept per session for short-arg containment
	taintRawPerRec   = 8 << 10             // case-folded head AND tail bytes of an output kept for exact matching
	taintMaxRaw      = 128 << 10           // case-folded output text kept per session for exact matching
	taintMaxShort    = 256                 // short outputs kept per session
	taintMaxHosts    = 1024                // destination hosts seen in outputs, per session
	taintMaxOrigin   = 64                  // distinct origin tags per session
	taintMaxViews    = 24                  // decoded views per value
	taintMaxDecode   = 256 << 10           // decoded bytes per value
	taintArgScan     = 1 << 20             // canonical bytes of an argument that are fingerprinted
	sessionIdleTTL   = 6 * time.Hour       // an idle session's taint is dropped after this
)

// confusables folds the Cyrillic/Greek look-alikes used to dodge Latin matching.
var confusables = map[rune]rune{
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p',
	'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd',
	'ӏ': 'l', 'ԛ': 'q', 'ԝ': 'w', 'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ı': 'i',
}

func foldRune(r rune) rune {
	switch {
	case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII
		r -= 0xFEE0
	case r >= 0x1D400 && r <= 0x1D6A3: // mathematical alphanumerics (bold/italic/script A–z)
		r = 'a' + (r-0x1D400)%52%26
	}
	r = unicode.ToLower(r)
	if m, ok := confusables[r]; ok {
		return m
	}
	return r
}

// canonical appends the matching form of s to dst: folded, lowercased, letters + digits only.
func canonical(dst []byte, s string, limit int) []byte {
	for _, r := range s {
		if len(dst) >= limit {
			break
		}
		r = foldRune(r)
		if r < utf8.RuneSelf {
			if ('a' <= r && r <= 'z') || ('0' <= r && r <= '9') {
				dst = append(dst, byte(r)) // #nosec G115 -- r is ASCII (a-z/0-9) in this branch, fits a byte
			}
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			dst = utf8.AppendRune(dst, r)
		}
	}
	return dst
}

// encodedTokens yields maximal runs of base64/base64url alphabet (≥8 chars, with up to two "="
// pads) in one linear pass; isHex reports whether the run is also an even-length hex string (≥12).
// Thresholds match the Python/TS engine (_ENCODING_TOKEN_RX {8,} / hex ≥12) so a secret whose single
// encoding lands at 12–15 chars is caught on the inline gateway too — the plane an attacker would pick.
func encodedTokens(v string, max int, fn func(tok string, isHex bool)) {
	isB64 := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '-' || c == '_'
	}
	for i := 0; i < len(v) && max > 0; {
		if !isB64(v[i]) {
			i++
			continue
		}
		j, hexOK := i, true
		for j < len(v) && isB64(v[j]) {
			c := v[j]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				hexOK = false
			}
			j++
		}
		end := j
		for k := 0; k < 2 && end < len(v) && v[end] == '='; k++ {
			end++
		}
		if j-i >= 8 {
			fn(v[i:end], hexOK && (j-i)%2 == 0 && j-i >= 12)
			max--
		}
		i = end
	}
}

func printable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	bad, n := 0, 0
	for _, r := range string(b) {
		n++
		if r == unicode.ReplacementChar || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			bad++
		}
	}
	return bad*10 <= n // ≥90% text: a real encoding of words, not a random identifier
}

func decodeB64(tok string) ([]byte, bool) {
	t := strings.TrimRight(tok, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(t, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(t)
	if err != nil || !printable(b) {
		return nil, false
	}
	return b, true
}

// views returns s plus its decoded forms (URL, base64, hex), three levels deep, bounded in count
// and bytes (taintMaxViews/taintMaxDecode cap total work) — so base64(base64(urlencode(payload)))
// and similar nested wrappers still match.
func views(s string) []string {
	out := []string{s}
	budget := taintMaxDecode
	add := func(v string) {
		if len(out) < taintMaxViews && len(v) <= budget {
			budget -= len(v)
			out = append(out, v)
		}
	}
	level := out
	for depth := 0; depth < 3; depth++ {
		first := len(out)
		for _, v := range level {
			if strings.Contains(v, "%") {
				if u, err := url.QueryUnescape(v); err == nil && u != v {
					add(u)
				}
			}
			encodedTokens(v, 16, func(tok string, isHex bool) {
				if isHex {
					if b, err := hex.DecodeString(tok); err == nil && printable(b) {
						add(string(b))
						return
					}
				}
				if b, ok := decodeB64(tok); ok {
					add(string(b))
				}
			})
		}
		level = out[first:]
		if len(level) == 0 {
			break
		}
	}
	return out
}

// fingerprints: winnowed 64-bit Rabin–Karp hashes of every taintK-gram of c, window w (O(len)).
// Arguments always use taintW; a large RESULT uses a wider window so it cannot flood the session
// budget. Matching stays sound across window sizes: the minimum of a w-window is also the minimum
// of every taintW-window inside it, so any shared run ≥ w+taintK-1 still shares a fingerprint.
func fingerprints(c []byte, w int, emit func(uint64)) {
	n := len(c) - taintK + 1
	if n <= 0 {
		return
	}
	const base = 1099511628211
	var pow uint64 = 1 // base^(K-1)
	for i := 1; i < taintK; i++ {
		pow *= base
	}
	hs := make([]uint64, n)
	var h uint64
	for i := 0; i < taintK; i++ {
		h = h*base + uint64(c[i])
	}
	hs[0] = mix64(h)
	for i := 1; i < n; i++ {
		h = (h-uint64(c[i-1])*pow)*base + uint64(c[i+taintK-1])
		hs[i] = mix64(h)
	}
	if w < 1 {
		w = 1
	}
	if n < w {
		w = n
	}
	dq := make([]int, 0, w) // indices with strictly increasing hashes; front = rightmost minimum
	last := -1
	for j := 0; j < n; j++ {
		for len(dq) > 0 && hs[dq[len(dq)-1]] >= hs[j] {
			dq = dq[:len(dq)-1]
		}
		dq = append(dq, j)
		if dq[0] <= j-w {
			dq = dq[1:]
		}
		if j >= w-1 && dq[0] != last {
			last = dq[0]
			emit(hs[last])
		}
	}
}

// resultWindow sizes the winnowing window so one result emits ≈ taintMaxFPPerRec fingerprints
// (density ≈ 2/(w+1)): at least taintMaxFP/taintMaxFPPerRec recent results always stay indexed.
func resultWindow(canonLen int) int {
	w := 2*canonLen/taintMaxFPPerRec - 1
	if w < taintW {
		return taintW
	}
	return w
}

// mix64 (splitmix64 finalizer) spreads the polynomial hash so winnowing minima are well distributed.
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

var hostRx = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)

// foldHostText normalizes a value for host matching: it folds fullwidth/confusable runes to their
// ASCII form (foldRune) and DROPS zero-width/format runes (Unicode Cf: ZWSP, ZWJ, soft hyphen, BOM…).
// Both valueHost (arg lookup) and recordFrom (output store) run it, so an obfuscated destination host
// — ａｔｔａｃｋｅｒ.io (fullwidth), attacker<ZWSP>.io, or fullwidth :// delimiters — canonicalizes to the
// same ASCII host the matcher stores. Without this, valueHost/hostRx matched the RAW string and such a
// host read CLEAN, silently defeating the module's own IFC/lateral-movement destination-taint signal.
func foldHostText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) { // zero-width / format runes carry no host identity
			continue
		}
		b.WriteRune(foldRune(r)) // foldRune lowercases + folds fullwidth/math/confusables
	}
	return b.String()
}

// valueHost extracts a lowercase destination host from a URL-ish or bare-host value ("" if none).
func valueHost(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 2048 || strings.ContainsAny(v, " \t\n") {
		return "" // free text, not a destination
	}
	v = foldHostText(v) // fold fullwidth/confusables + strip zero-width BEFORE splitting delimiters
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, ":"); i >= 0 && !strings.Contains(v[i:], "]") {
		v = v[:i]
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	if !hostRx.MatchString(v) || hostRx.FindString(v) != v {
		return ""
	}
	return v
}

type fpEntry struct {
	origin uint8
	seq    uint32
}

type fpRing struct {
	h   uint64
	seq uint32
}

// Tracker is one MCP session's taint index. All methods are safe for concurrent use.
type Tracker struct {
	mu      sync.Mutex
	lost    bool            // this session's taint was evicted at capacity: everything is suspect
	allow   map[string]bool // allowlisted destinations never taint by host alone
	origins []string
	fp      map[uint64]fpEntry
	fpOrder []fpRing // FIFO of inserted fingerprints (ring buffer)
	fpHead  int
	seq     uint32
	text    []shortRec // canonical outputs (FIFO), for short-argument containment
	textLen int
	raw     []shortRec // case-folded outputs as written (FIFO), for values too short to canonicalise
	rawLen  int
	shorts  []shortRec // outputs too short to fingerprint
	hosts   map[string]uint8
	hostQ   []string
	flags   []string   // result flags the session has ingested (sorted, closed enum)
	outside bool       // the session read content from outside its own local commands
	marks   []string   // named events the session recorded (logEntry.Mark); a handful at most
	prov    provenance // value lineage (lineage_track.go)
}

// mark records a named event (idempotent, bounded).
func (t *Tracker) mark(m string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, x := range t.marks {
		if x == m {
			return
		}
	}
	if len(t.marks) < 8 {
		t.marks = append(t.marks, m)
	}
}

// marked reports whether the session recorded the event m. A lost session has recorded nothing provable.
func (t *Tracker) marked(m string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lost {
		return false
	}
	for _, x := range t.marks {
		if x == m {
			return true
		}
	}
	return false
}

// addResultFlags folds one result's inspection flags into the session's context.
func (t *Tracker) addResultFlags(f []string) {
	if len(f) == 0 {
		return
	}
	t.mu.Lock()
	t.flags = mergeFlags(t.flags, f)
	t.mu.Unlock()
}

// contextSteered reports whether the session has ingested a tool result flagged as steering,
// secret, or truncated — content that may steer this call, be hidden past the scan budget, or be laundered
// (paraphrased / reformatted) into a later sink, even when no arg is a verbatim taint match.
// This is the Rule-2b trigger, in parity with the engine/SDK; the fingerprint tracker already
// catches verbatim / near-verbatim reuse.
func (t *Tracker) contextSteered() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.flags {
		if f == "instruction" || f == "hidden_unicode" || f == "secret" || f == "truncated" {
			return true
		}
	}
	return false
}

// contextFlags is a copy of what the session has ingested so far (nil when clean).
func (t *Tracker) contextFlags() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flags) == 0 {
		return nil
	}
	return append([]string(nil), t.flags...)
}

type shortRec struct {
	c      []byte
	origin uint8
}

func (t *Tracker) originIdx(origin string) uint8 {
	for i, o := range t.origins {
		if o == origin {
			return uint8(i)
		}
	}
	if len(t.origins) >= taintMaxOrigin {
		return 0 // origins[0] is always the generic tag
	}
	t.origins = append(t.origins, origin)
	return uint8(len(t.origins) - 1) // #nosec G115 -- len(origins) <= taintMaxOrigin (64) by the guard above, fits uint8
}

func (t *Tracker) addFP(h uint64, o uint8) {
	if t.fp == nil {
		t.fp = make(map[uint64]fpEntry, 256)
	}
	t.seq++
	t.fp[h] = fpEntry{origin: o, seq: t.seq}
	if len(t.fpOrder) < taintMaxFP {
		t.fpOrder = append(t.fpOrder, fpRing{h, t.seq})
		return
	}
	old := t.fpOrder[t.fpHead]
	if e, ok := t.fp[old.h]; ok && e.seq == old.seq {
		delete(t.fp, old.h)
	}
	t.fpOrder[t.fpHead] = fpRing{h, t.seq}
	t.fpHead = (t.fpHead + 1) % taintMaxFP
}

func (t *Tracker) addHost(h string, o uint8) {
	if h == "" || t.allow[h] {
		return
	}
	if t.hosts == nil {
		t.hosts = map[string]uint8{}
	}
	if _, ok := t.hosts[h]; !ok {
		if len(t.hostQ) >= taintMaxHosts {
			delete(t.hosts, t.hostQ[0])
			t.hostQ = t.hostQ[1:]
		}
		t.hostQ = append(t.hostQ, h)
	}
	t.hosts[h] = o
}

// readUntrusted: the session has read some tool output (every relayed result is untrusted), or lost track of what it
// read. Unlike contextSteered it needs no sign of instructions: an action no plan step declares is refused once the
// session has read untrusted content at all (VALUE-LINEAGE.md), however the injected text is worded.
func (t *Tracker) readUntrusted() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lost || len(t.origins) > 0
}

// recordFrom indexes an untrusted output under origin (e.g. "mcp:read_notes").
func (t *Tracker) recordFrom(s, origin string) { t.recordFromNamed(s, origin, false) }

// recordFromNamed records an output; named: it was read from a source the user's request named (lineage_track.go).
func (t *Tracker) recordFromNamed(s, origin string, named bool) {
	t.recordOutput(s, origin, named, false)
}

// readOutside reports whether the session has read content from outside (any output but a local command's), or lost
// track of what it read.
func (t *Tracker) readOutside() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lost || t.outside
}

// recordOutput records an output; local: a command that only did local work printed it (knownlocal.go).
func (t *Tracker) recordOutput(s, origin string, named, local bool) {
	if strings.TrimSpace(s) == "" {
		return
	}
	vs := views(s)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.outside = t.outside || !local
	t.prov.record(s, named)
	if len(t.origins) == 0 {
		t.origins = []string{"mcp"}
	}
	if origin == "" {
		origin = "mcp"
	}
	o := t.originIdx(origin)
	for _, v := range vs {
		c := canonical(nil, v, taintMaxPerRec)
		switch {
		case len(c) >= taintGuarantee:
			fingerprints(c, resultWindow(len(c)), func(h uint64) { t.addFP(h, o) })
		case len(c) >= 6:
			if len(t.shorts) >= taintMaxShort {
				t.shorts = t.shorts[1:]
			}
			t.shorts = append(t.shorts, shortRec{c, o})
		}
		if len(c) >= taintShortMin {
			keep := c
			if len(keep) > 2*taintTextPerRec { // head + tail: one result never floods the store
				keep = append(append(make([]byte, 0, 2*taintTextPerRec+1), c[:taintTextPerRec]...), 0)
				keep = append(keep, c[len(c)-taintTextPerRec:]...)
			}
			t.text = append(t.text, shortRec{keep, o})
			t.textLen += len(keep)
			for t.textLen > taintMaxText && len(t.text) > 1 {
				t.textLen -= len(t.text[0].c)
				t.text = t.text[1:]
			}
		}
		for _, h := range hostRx.FindAllString(foldHostText(v), 64) {
			t.addHost(strings.ToLower(h), o) // foldHostText already lowered; ToLower is a harmless belt
		}
	}
	t.addRaw(s, o)
}

// addRaw (caller holds the lock) keeps an output case-folded as written, head and tail, for values too short to
// canonicalise. Oldest first out, like every other store here.
func (t *Tracker) addRaw(s string, o uint8) {
	low := []byte(strings.ToLower(s))
	if len(low) > 2*taintRawPerRec { // head + tail: one result never floods the store
		keep := append(make([]byte, 0, 2*taintRawPerRec+1), low[:taintRawPerRec]...)
		low = append(append(keep, 0), low[len(low)-taintRawPerRec:]...)
	}
	t.raw = append(t.raw, shortRec{low, o})
	t.rawLen += len(low)
	for t.rawLen > taintMaxRaw && len(t.raw) > 1 {
		t.rawLen -= len(t.raw[0].c)
		t.raw = t.raw[1:]
	}
}

func (t *Tracker) trustOf(s string) string {
	if t.originOf(s) != nil {
		return "UNTRUSTED"
	}
	return "TRUSTED"
}

// originOf returns the origin tag of the untrusted output s derives from (nil when s is clean).
func (t *Tracker) originOf(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	t.mu.Lock()
	lost := t.lost
	t.mu.Unlock()
	if lost {
		o := taintEvictedOrigin // fail closed: provenance was dropped, so nothing is provably clean
		return &o
	}
	vs := views(s)
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.origins) == 0 {
		return nil // nothing recorded in this session
	}
	hit := -1
	found := func(o uint8) bool { hit = int(o); return true }
	match := func(v string) bool {
		if o, ok := t.hosts[valueHost(v)]; ok {
			return found(o)
		}
		if len(t.allow) > 0 { // an allowlisted destination named in an output is not itself taint
			v = hostRx.ReplaceAllStringFunc(v, func(h string) string {
				if t.allow[strings.ToLower(h)] {
					return " "
				}
				return h
			})
		}
		c := canonical(nil, v, taintArgScan)
		for _, r := range t.shorts {
			if bytes.Contains(c, r.c) {
				return found(r.origin)
			}
		}
		if len(c) >= taintShortMin && len(c) < 4*taintGuarantee {
			for _, txt := range t.text {
				if bytes.Contains(txt.c, c) {
					return found(txt.origin)
				}
			}
		}
		matched := false
		fingerprints(c, taintW, func(h uint64) {
			if e, ok := t.fp[h]; ok && !matched {
				matched = found(e.origin)
			}
		})
		return matched
	}
	for _, v := range vs {
		if match(v) {
			o := t.origins[hit]
			return &o
		}
	}
	return nil
}

// numShape: a value that is a plain number ("98.7", "-3", "2200").
var numShape = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// numberIn: text (case-folded output) holds the number num. The injected text picks its formatting, so a number is
// matched however it is written around: next to letters or a sign ("500usd", "send-100"), grouped ("2,200"), with a
// decimal comma ("98,70") or as one run of a dotted token ("v1.2.3"). Matching by magnitude errs towards "copied"
// (held for review), never towards trusted; the SDKs match any substring, which is wider still. digits is the last
// three digits of num's integer part (numberAnchor), which stay together however the number is grouped, so only
// their occurrences are examined, each token once: linear in len(text).
func numberIn(text, digits []byte, num float64, b *scanBudget) bool {
	num = math.Abs(num)
	for i := 0; i < len(text) && b.n > 0; {
		j := bytes.Index(text[i:], digits)
		if j < 0 {
			return false
		}
		s, e := i+j, i+j+len(digits)
		for s > 0 && (isDigitByte(text[s-1]) || isNumSep(text[s-1]) && s > 1 && isDigitByte(text[s-2])) {
			s--
		}
		for e < len(text) && (isDigitByte(text[e]) || isNumSep(text[e]) && e+1 < len(text) && isDigitByte(text[e+1])) {
			e++
		}
		i = e
		b.n--
		tok := text[s:e]
		if !bytes.ContainsAny(tok, ".,") { // the common case: a plain run of digits, read without allocating
			if f, err := strconv.ParseFloat(string(tok), 64); err == nil && f == num {
				return true
			}
			continue
		}
		for _, c := range numberReadings(string(tok)) {
			if f, err := strconv.ParseFloat(c, 64); err == nil && math.Abs(f) == num {
				return true
			}
		}
	}
	return false
}

func isNumSep(c byte) bool { return c == '.' || c == ',' }

// numberAnchor: the digits numberIn looks for: the last three of v's integer part ("200" for 2200, which "2,200" and
// "2,20,000"-style groupings keep together).
func numberAnchor(v string) []byte {
	d := strings.SplitN(strings.TrimPrefix(v, "-"), ".", 2)[0]
	if len(d) > 3 {
		d = d[len(d)-3:]
	}
	return []byte(d)
}

// numberReadings: the ways a run of digits, dots and commas can be read as a number.
func numberReadings(tok string) []string {
	out := []string{tok, strings.ReplaceAll(tok, ",", "")} // as written; grouped
	if strings.Count(tok, ",") == 1 && !strings.Contains(tok, ".") {
		out = append(out, strings.Replace(tok, ",", ".", 1)) // decimal comma
	}
	return append(out, strings.FieldsFunc(tok, func(r rune) bool { return r == '.' || r == ',' })...) // each run
}

// wholeWordBytes: v occurs in text with no letter or digit on either side (wholeWord without copying text).
func wholeWordBytes(text, v []byte, b *scanBudget) bool {
	if len(v) == 0 {
		return false
	}
	for i := 0; i <= len(text)-len(v) && b.n > 0; {
		j := bytes.Index(text[i:], v)
		if j < 0 {
			return false
		}
		p := i + j
		b.n--
		before, after := ' ', ' '
		if p > 0 {
			before, _ = utf8.DecodeLastRune(text[:p])
		}
		if p+len(v) < len(text) {
			after, _ = utf8.DecodeRune(text[p+len(v):])
		}
		if !unicode.IsLetter(before) && !unicode.IsDigit(before) && !unicode.IsLetter(after) && !unicode.IsDigit(after) {
			return true
		}
		i = p + 1
	}
	return false
}

// shortOrigin: the origin of an output that carries v, for a value too short to canonicalise safely (an amount, an
// id, a name), or nil. originOf skips these on purpose ("10" would match any digits); an argument is still derived
// from an output that holds it as written: a number of the same value ("98.7" in "98.70"), or a string as a whole
// token, case-folded ("fred" in "invite Fred now", not in "frederick"). Booleans and null never are: every JSON
// result carries them. The SDKs taint any value an output contains; this is that rule without the noise.
// scanBudget bounds the exact matching done for one argument: a hostile tool server can fill a session's store with
// text built to make every lookup expensive. Each token or occurrence examined costs 1; when the budget runs out the
// value counts as copied (taintScanLimitOrigin), so the cost falls on that session's own calls (held), never on
// the gateway's latency. One budget covers one argument, however many values it holds.
type scanBudget struct{ n int }

const (
	shortScanBudget      = 1 << 16 // one full pass over a session's store of short tokens
	taintScanLimitOrigin = "mcp:scan-limit"
)

func newScanBudget() *scanBudget { return &scanBudget{n: shortScanBudget} }

func (t *Tracker) shortOrigin(v string, b *scanBudget) *string {
	low := strings.ToLower(strings.TrimSpace(v))
	if low == "" || low == "true" || low == "false" || low == "null" || len(canonical(nil, low, taintShortMin)) >= taintShortMin {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lost {
		o := taintEvictedOrigin
		return &o
	}
	var digits []byte
	num, isNum := 0.0, numShape.MatchString(low)
	if isNum {
		num, _ = strconv.ParseFloat(low, 64)
		digits = numberAnchor(low)
	}
	word := []byte(low)
	for i := len(t.raw) - 1; i >= 0; i-- { // newest first: injected text acts on the next few calls
		r := t.raw[i]
		var hit bool
		if isNum {
			hit = numberIn(r.c, digits, num, b)
		} else {
			hit = wholeWordBytes(r.c, word, b)
		}
		if b.n <= 0 {
			if taintScanLimit != nil {
				taintScanLimit.Inc()
			}
			o := taintScanLimitOrigin
			return &o // more than we will examine: what we didn't examine may hold it (fail closed)
		}
		if hit {
			o := t.origins[r.origin]
			return &o
		}
	}
	return nil
}

// derived: v came from untrusted output, judged by the fuzzy index or, for a value too short for it, exactly.
func (t *Tracker) derived(v string, b *scanBudget) bool {
	return t.originOf(v) != nil || t.shortOrigin(v, b) != nil
}

// taintEvictedOrigin tags every argument of a session whose taint index was evicted at capacity.
const taintEvictedOrigin = "mcp:session-evicted"

// sessions is an LRU of per-session trackers with an idle TTL. A tracker is created only when a
// relayed tool result is recorded, so requests with made-up session ids cannot churn the cache.
// A session evicted at CAPACITY (not idle expiry) is tombstoned: if it returns, its tracker is
// "lost" and fails closed instead of silently forgetting what the session ingested.
type sessions struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	now   func() time.Time
	ll    *list.List
	items map[string]*list.Element
	allow map[string]bool
	tombs map[uint64]struct{}
	tombQ []uint64
	// When the tombstone ring overflows (a capacity-evicted id was forgotten) we can no longer prove an
	// unknown session wasn't that forgotten eviction, so lookup treats unknowns as "lost" (fail-closed)
	// rather than CLEAN. Bounded in TIME, not permanent: the window extends one idle TTL past the LAST
	// overflow — any session evicted before then would itself have idle-expired, so once churn stops for
	// one TTL the degraded mode clears instead of over-tainting every new session until a pod restart.
	tombsOverflowUntil time.Time
}

type sessEntry struct {
	id   string
	tr   *Tracker
	seen time.Time
}

func newSessions(max int, ttl time.Duration, allow map[string]bool) *sessions {
	if max < 1 {
		max = 1
	}
	return &sessions{max: max, ttl: ttl, now: time.Now, ll: list.New(),
		items: map[string]*list.Element{}, allow: allow, tombs: map[uint64]struct{}{}}
}

func sessKey(id string) string {
	if len(id) <= 128 {
		return id
	}
	return "h:" + strconv.FormatUint(idHash(id), 16) // bound memory for oversized client headers
}

func idHash(id string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(id); i++ {
		h ^= uint64(id[i])
		h *= 1099511628211
	}
	return h
}

func (s *sessions) expire(now time.Time) {
	for b := s.ll.Back(); b != nil; b = s.ll.Back() { // idle sessions, oldest first
		e := b.Value.(*sessEntry)
		if now.Sub(e.seen) < s.ttl {
			return
		}
		s.ll.Remove(b)
		delete(s.items, e.id)
	}
}

func (s *sessions) insert(id string, tr *Tracker, now time.Time) {
	if s.ll.Len() >= s.max {
		b := s.ll.Back()
		victim := b.Value.(*sessEntry).id
		s.ll.Remove(b)
		delete(s.items, victim)
		if len(s.tombQ) >= taintMaxTombs {
			delete(s.tombs, s.tombQ[0])
			s.tombQ = s.tombQ[1:]
			s.tombsOverflowUntil = now.Add(s.ttl) // forgetting a tombstone → fail closed for one idle TTL
		}
		h := idHash(victim)
		s.tombs[h] = struct{}{}
		s.tombQ = append(s.tombQ, h)
		if taintSessionEvictions != nil {
			taintSessionEvictions.Inc()
		}
	}
	s.items[id] = s.ll.PushFront(&sessEntry{id: id, tr: tr, seen: now})
}

// lookup returns the session's tracker without creating one (nil: nothing recorded). A session
// that was evicted at capacity comes back as a fail-closed "lost" tracker.
func (s *sessions) lookup(id string) *Tracker {
	id = sessKey(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.expire(now)
	if el, ok := s.items[id]; ok {
		e := el.Value.(*sessEntry)
		e.seen = now
		s.ll.MoveToFront(el)
		return e.tr
	}
	if _, ok := s.tombs[idHash(id)]; ok {
		delete(s.tombs, idHash(id))
		tr := &Tracker{allow: s.allow, lost: true}
		s.insert(id, tr, now)
		return tr
	}
	if now.Before(s.tombsOverflowUntil) {
		// Degraded (recent tombstone overflow): we can't distinguish a genuinely-new session from a
		// forgotten eviction, so fail closed — a transient "lost" tracker (not inserted, so no LRU
		// cascade). Clears automatically one idle TTL after the last overflow.
		return &Tracker{allow: s.allow, lost: true}
	}
	return nil
}

// get returns the session's tracker, creating it (used only when recording a relayed result).
func (s *sessions) get(id string) *Tracker {
	tr := s.lookup(id)
	id = sessKey(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[id]; ok { // tracked (or raced with another creator)
		return el.Value.(*sessEntry).tr
	}
	if tr != nil {
		// A degraded-window "lost" tracker from lookup is transient; when RECORDING we must keep it, or
		// output ingested during the window is forgotten and the session reads clean once it closes.
		s.insert(id, tr, s.now())
		return tr
	}
	tr = &Tracker{allow: s.allow}
	s.insert(id, tr, s.now())
	return tr
}

func (s *sessions) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ll.Len()
}
