// Destination intel, enforced inline (design/INLINE-INTEL.md).
//
// The control plane serves each workspace a signed bundle of destination fingerprints (never hostnames), each
// with a category and an action, plus network ranges (xtrom.intel/2: fingerprints packed 16 bytes each per
// category and action). Every destination host a call names, and each of its parent domains, is checked before the
// call goes out; an address the egress proxy is about to dial is checked too (a domain that resolves to a known C2
// address is refused at connect time):
//   - block (the workspace's own indicators; malware, phishing and C2 feeds) → BLOCK, never approvable;
//   - hold (paste sites and file drops, callback catchers, public tunnels) → an allowed call becomes STEP_UP,
//     approvable like any hold, unless the agent's policy explicitly allowlists that destination.
//
// Intel only tightens: an unreachable control plane or an invalid bundle keeps the last verified one (also kept
// on disk across restarts), and a bundle older than the one in force is refused.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	intelSchemaV1    = "xtrom.intel/1"
	intelSchema      = "xtrom.intel/2"
	intelRefresh     = 10 * time.Minute
	layerIntel       = "L2:intel"
	rcIntelBlock     = "intel.known_bad_destination"
	rcIntelHold      = "intel.risky_destination"
	intelMaxEntries  = 2_000_000
	intelMaxNets     = 10_000
	intelMaxBodySize = 64 << 20
)

type intelEntry struct {
	Fp     string `json:"fp"`
	Cat    string `json:"cat"`
	Action string `json:"action"` // block | hold
}

// intelSet is one (category, action) group of fingerprints, 16 raw bytes each, base64.
type intelSet struct {
	Cat    string `json:"cat"`
	Action string `json:"action"`
	N      int    `json:"n"`
	Fps    string `json:"fps"`
}

type intelNet struct {
	Cidr   string `json:"cidr"`
	Cat    string `json:"cat"`
	Action string `json:"action"`
}

type intelPayload struct {
	Schema   string       `json:"schema"`
	Tenant   string       `json:"tenant"`
	SignedAt int64        `json:"signed_at"`
	Entries  []intelEntry `json:"entries"` // xtrom.intel/1
	Sets     []intelSet   `json:"sets"`    // xtrom.intel/2
	Nets     []intelNet   `json:"nets"`    // xtrom.intel/2
}

// The in-memory form: one sorted array (about 20 bytes per indicator, binary search), not a map of strings.
type intelRec struct {
	fp    [16]byte
	cat   uint16
	block bool
}

type intelNetRec struct {
	p     netip.Prefix
	cat   uint16
	block bool
}

type intelIndex struct {
	recs []intelRec
	nets []intelNetRec
	cats []string
}

func (x *intelIndex) size() int { return len(x.recs) + len(x.nets) }

func (x *intelIndex) entry(cat uint16, block bool, fp string) intelEntry {
	a := "hold"
	if block {
		a = "block"
	}
	return intelEntry{Fp: fp, Cat: x.cats[cat], Action: a}
}

func (x *intelIndex) byFp(fp [16]byte) (intelRec, bool) {
	i := sort.Search(len(x.recs), func(i int) bool { return bytes.Compare(x.recs[i].fp[:], fp[:]) >= 0 })
	if i < len(x.recs) && x.recs[i].fp == fp {
		return x.recs[i], true
	}
	return intelRec{}, false
}

func (x *intelIndex) byAddr(a netip.Addr) (intelNetRec, bool) {
	var best intelNetRec
	found := false
	for _, n := range x.nets {
		if n.p.Contains(a) && (!found || (n.block && !best.block)) {
			best, found = n, true
		}
	}
	return best, found
}

// egressIntel is the intel the egress dial guard consults for the address it is about to connect to.
var egressIntel atomic.Pointer[IntelCache]

// IntelCache holds the workspace's verified intel bundle.
type IntelCache struct {
	cpURL, tenant, token string
	verifier             policyVerifier // nil only for local runs (unsigned accepted)
	file                 string         // kept bundle ("" → not kept)
	client               *http.Client

	mu       sync.RWMutex
	idx      *intelIndex
	signedAt int64
	etag     string
	lastOK   time.Time
}

func NewIntelCache(cpURL, tenant, token string, v policyVerifier, file string) *IntelCache {
	c := &IntelCache{cpURL: cpURL, tenant: tenant, token: token, verifier: v, file: file,
		client: newCPClient(30 * time.Second), idx: &intelIndex{}}
	if file != "" {
		if err := c.loadFile(); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("intel: kept bundle not used: %v", err)
		}
	}
	return c
}

// verify checks the envelope (signature, pinned key), the schema, the tenant and the rollback guard.
func (c *IntelCache) verify(env struct {
	Bundle *signedBundle `json:"bundle"`
	Intel  *intelPayload `json:"intel"`
}, minAt int64) (*intelPayload, error) {
	if env.Bundle == nil {
		if c.verifier != nil || env.Intel == nil {
			return nil, errUnsignedBundle // a verifying gateway takes only a signed bundle
		}
		return env.Intel, nil
	}
	raw, err := verifyEnvelope(c.verifier, env.Bundle)
	if err != nil {
		return nil, err
	}
	var p intelPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("intel payload: %w", err)
	}
	n := len(p.Entries)
	for _, st := range p.Sets {
		n += st.N
	}
	switch {
	case p.Schema != intelSchema && p.Schema != intelSchemaV1:
		return nil, fmt.Errorf("unsupported intel schema %q", p.Schema)
	case p.Tenant != c.tenant:
		return nil, fmt.Errorf("intel bundle is for %q, not %q", p.Tenant, c.tenant)
	case p.SignedAt < minAt:
		return nil, fmt.Errorf("intel bundle is older than the one in force (%d < %d)", p.SignedAt, minAt)
	case n > intelMaxEntries || len(p.Nets) > intelMaxNets:
		return nil, fmt.Errorf("intel bundle too large (%d entries, %d ranges)", n, len(p.Nets))
	}
	return &p, nil
}

// index builds the in-memory form, refusing a malformed set or range (the whole bundle, never part of it).
func index(p *intelPayload) (*intelIndex, error) {
	x := &intelIndex{}
	cats := map[string]uint16{}
	catOf := func(c string) uint16 {
		if i, ok := cats[c]; ok {
			return i
		}
		cats[c] = uint16(len(x.cats)) // #nosec G115 -- categories are a handful of names
		x.cats = append(x.cats, c)
		return cats[c]
	}
	add := func(fp []byte, cat, action string) {
		var r intelRec
		copy(r.fp[:], fp)
		r.cat, r.block = catOf(cat), action == "block"
		x.recs = append(x.recs, r)
	}
	for _, e := range p.Entries {
		raw, err := hex.DecodeString(e.Fp)
		if err != nil || len(raw) != 16 || (e.Action != "block" && e.Action != "hold") {
			continue // v1 tolerated malformed entries by skipping them
		}
		add(raw, e.Cat, e.Action)
	}
	for _, st := range p.Sets {
		raw, err := base64.StdEncoding.DecodeString(st.Fps)
		if err != nil || len(raw) != 16*st.N || (st.Action != "block" && st.Action != "hold") {
			return nil, fmt.Errorf("malformed intel set %s/%s", st.Cat, st.Action)
		}
		for i := 0; i < st.N; i++ {
			add(raw[16*i:16*i+16], st.Cat, st.Action)
		}
	}
	for _, n := range p.Nets {
		pfx, err := netip.ParsePrefix(n.Cidr)
		if err != nil || (n.Action != "block" && n.Action != "hold") {
			return nil, fmt.Errorf("malformed intel range %q", n.Cidr)
		}
		x.nets = append(x.nets, intelNetRec{p: pfx.Masked(), cat: catOf(n.Cat), block: n.Action == "block"})
	}
	sort.Slice(x.recs, func(i, j int) bool {
		if c := bytes.Compare(x.recs[i].fp[:], x.recs[j].fp[:]); c != 0 {
			return c < 0
		}
		return x.recs[i].block && !x.recs[j].block // the strongest first for a duplicate
	})
	out := x.recs[:0]
	for i, r := range x.recs {
		if i == 0 || r.fp != x.recs[i-1].fp {
			out = append(out, r)
		}
	}
	x.recs = out
	return x, nil
}

func (c *IntelCache) apply(p *intelPayload, etag string) error {
	x, err := index(p)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.idx, c.signedAt, c.etag, c.lastOK = x, p.SignedAt, etag, time.Now()
	c.mu.Unlock()
	return nil
}

// Refresh pulls the bundle. On any failure the bundle in force stays (intel only tightens).
func (c *IntelCache) Refresh() error {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(c.cpURL, "/")+"/v1/gateway/intel", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("x-xtrom-api-version", apiVersion)
	c.mu.RLock()
	etag, minAt := c.etag, c.signedAt
	c.mu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		c.mu.Lock()
		c.lastOK = time.Now()
		c.mu.Unlock()
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("intel: control plane returned " + resp.Status)
	}
	body, err := readCPBody(resp)
	if err != nil {
		return err
	}
	var ref struct {
		URL    string `json:"bundle_url"`
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	if json.Unmarshal(body, &ref) == nil && ref.URL != "" {
		if body, err = c.fetchLarge(ref.URL, ref.SHA256, ref.Size); err != nil {
			return fmt.Errorf("intel bundle: %w", err)
		}
	}
	var env struct {
		Bundle *signedBundle `json:"bundle"`
		Intel  *intelPayload `json:"intel"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return err
	}
	p, err := c.verify(env, minAt)
	if err != nil {
		return fmt.Errorf("intel bundle rejected: %w", err)
	}
	if err := c.apply(p, resp.Header.Get("ETag")); err != nil {
		return fmt.Errorf("intel bundle rejected: %w", err)
	}
	c.keep(body)
	return nil
}

// fetchLarge reads a bundle too large to inline from the short-lived link the control plane gave, and checks its
// digest before anything parses it. The signature inside is verified as for any bundle.
func (c *IntelCache) fetchLarge(url, wantSHA string, size int) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") || len(wantSHA) != 64 || size <= 0 || size > intelMaxBodySize {
		return nil, errors.New("bad bundle reference")
	}
	resp, err := c.client.Get(url) // #nosec G107 -- a presigned link from the authenticated control plane; digest-checked
	if err != nil {
		return nil, err
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("bundle download returned " + resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, intelMaxBodySize+1))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if len(b) > intelMaxBodySize || hex.EncodeToString(sum[:]) != wantSHA {
		return nil, errors.New("bundle download does not match its digest")
	}
	return b, nil
}

func (c *IntelCache) keep(body []byte) {
	if c.file == "" {
		return
	}
	tmp := c.file + ".tmp"
	if err := os.MkdirAll(filepath.Dir(c.file), 0o700); err != nil {
		return
	}
	if os.WriteFile(tmp, body, 0o600) == nil {
		_ = os.Rename(tmp, c.file)
	}
}

// loadFile restores the last verified bundle after a restart (re-verified; intel never loosens with age).
func (c *IntelCache) loadFile() error {
	b, err := os.ReadFile(c.file)
	if err != nil {
		return err
	}
	var env struct {
		Bundle *signedBundle `json:"bundle"`
		Intel  *intelPayload `json:"intel"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	p, err := c.verify(env, 0)
	if err != nil {
		return err
	}
	return c.apply(p, "")
}

func (c *IntelCache) StartBackgroundRefresh(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(intelRefresh)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := c.Refresh(); err != nil {
					log.Printf("intel: refresh failed (keeping the bundle in force): %v", err)
				}
			}
		}
	}()
}

// candidates is what a host is matched by: the host itself and each parent domain with at least two labels (the
// control plane refuses public-suffix indicators, so a parent never stands for a whole TLD).
func candidates(host string) []string {
	h := stripPort(host)
	if h == "" {
		return nil
	}
	out := []string{h}
	if ipKind(h) != "" {
		return out
	}
	labels := strings.Split(h, ".")
	for i := 1; i <= len(labels)-2; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// lookup returns the strictest entry matching any of hosts (their parent domains and, for an address, the ranges).
func (c *IntelCache) lookup(hosts []string) (intelEntry, bool) {
	if c == nil {
		return intelEntry{}, false
	}
	c.mu.RLock()
	x := c.idx
	c.mu.RUnlock()
	if x == nil || x.size() == 0 {
		return intelEntry{}, false
	}
	var best intelEntry
	found := false
	take := func(e intelEntry) {
		if !found || (e.Action == "block" && best.Action != "block") {
			best, found = e, true
		}
	}
	for _, h := range hosts {
		for _, cand := range candidates(h) {
			fp := destFingerprint(cand)
			var key [16]byte
			if raw, err := hex.DecodeString(fp); err == nil && len(raw) == 16 {
				copy(key[:], raw)
				if r, ok := x.byFp(key); ok {
					take(x.entry(r.cat, r.block, fp))
				}
			}
			if a, err := netip.ParseAddr(cand); err == nil {
				if n, ok := x.byAddr(a.Unmap()); ok {
					take(x.entry(n.cat, n.block, n.p.String()))
				}
			}
		}
	}
	return best, found
}

// lookupAddr is the dial-time check: is the address about to be connected to listed (exactly or by range)?
func (c *IntelCache) lookupAddr(a netip.Addr) (intelEntry, bool) {
	return c.lookup([]string{a.Unmap().String()})
}

// applyIntel tightens a decision for the destinations it names: block → BLOCK (unapprovable), hold → an allowed
// call becomes STEP_UP unless the policy allowlists every matching destination. Never loosens.
func applyIntel(dec Decision, c *IntelCache, hosts []string, allow map[string]bool) Decision {
	if c == nil || dec.Verdict == "BLOCK" {
		return dec
	}
	e, ok := c.lookup(hosts)
	if !ok {
		return dec
	}
	if e.Action == "block" {
		dec.Verdict, dec.Layer, dec.ReasonCode = "BLOCK", layerIntel, rcIntelBlock
		dec.Reason = "destination matches " + e.Cat + " intel"
		return dec
	}
	if dec.Verdict != "ALLOW" {
		return dec
	}
	for _, h := range hosts {
		if h != "" && !allow[h] { // the decide path's own allowlist match
			dec.Verdict, dec.Layer, dec.ReasonCode = "STEP_UP", layerIntel, rcIntelHold
			dec.Reason = "destination matches " + e.Cat + " intel: a person decides"
			return dec
		}
	}
	return dec
}

// callHosts is every destination host a call names.
func callHosts(args map[string]Arg) []string {
	hosts := egressHosts(args)
	if h := hostOf(args); h != "" {
		hosts = append(hosts, h)
	}
	return hosts
}
