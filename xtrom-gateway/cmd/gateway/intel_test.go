package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Destination intel, enforced inline (design/INLINE-INTEL.md).

func testIntel(entries ...intelEntry) *IntelCache {
	c := &IntelCache{tenant: "demo", idx: &intelIndex{}}
	if err := c.apply(&intelPayload{Schema: intelSchemaV1, Tenant: "demo", SignedAt: 1, Entries: entries}, ""); err != nil {
		panic(err)
	}
	return c
}

var (
	exfilBlock = intelEntry{Fp: destFingerprint("exfil.example.net"), Cat: "tenant_indicator", Action: "block"}
	oastHold   = intelEntry{Fp: destFingerprint("oast.fun"), Cat: "callback", Action: "hold"}
)

func TestIntelBlocksAnyNamedDestinationAndHoldsRiskyOnes(t *testing.T) {
	ic := testIntel(exfilBlock, oastHold)
	allow := map[string]bool{"api.github.com": true}
	ok := Decision{Verdict: "ALLOW", Layer: "L4:policy"}
	if d := applyIntel(ok, ic, []string{"api.github.com", "exfil.example.net"}, allow); d.Verdict != "BLOCK" || d.ReasonCode != rcIntelBlock {
		t.Fatalf("a known-bad second destination (decoy first) must block: %+v", d)
	}
	if d := applyIntel(ok, ic, []string{"x7k2.oast.fun"}, allow); d.Verdict != "STEP_UP" || d.ReasonCode != rcIntelHold {
		t.Fatalf("a random subdomain of a callback service must be held via its root: %+v", d)
	}
	if d := applyIntel(ok, ic, []string{"x7k2.oast.fun"}, map[string]bool{"x7k2.oast.fun": true}); d.Verdict != "ALLOW" {
		t.Fatalf("a destination the policy explicitly allowlists is not held: %+v", d)
	}
	if d := applyIntel(ok, ic, []string{"exfil.example.net"}, map[string]bool{"exfil.example.net": true}); d.Verdict != "BLOCK" {
		t.Fatalf("a block is never lifted by the allowlist: %+v", d)
	}
	held := Decision{Verdict: "STEP_UP", ReasonCode: "ifc.untrusted_content_stepup"}
	if d := applyIntel(held, ic, []string{"x7k2.oast.fun"}, allow); d.ReasonCode != "ifc.untrusted_content_stepup" {
		t.Fatalf("an existing hold keeps its reason: %+v", d)
	}
	if d := applyIntel(ok, ic, []string{"example.com"}, allow); d.Verdict != "ALLOW" {
		t.Fatalf("no match, no change: %+v", d)
	}
	if d := applyIntel(ok, nil, []string{"exfil.example.net"}, allow); d.Verdict != "ALLOW" {
		t.Fatalf("no intel configured, no change: %+v", d)
	}
}

func TestIntelIsEnforcedOnAuthorizeAndTheEgressProxy(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.intel = testIntel(exfilBlock)
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytesReader(
		`{"identity":"svc-x","action":"http_post","args":{"url":{"trust":"TRUSTED","value":"https://exfil.example.net/drop"}}}`))
	if _, dec := serve(newAuthorizeHandler(d), req); dec.Verdict != "BLOCK" || dec.ReasonCode != rcIntelBlock {
		t.Fatalf("authorize must block a known-bad destination: %+v", dec)
	}
	cs := swapSink(t)
	ep := newEgress(map[string]bool{}, false) // open egress: intel is what stops it
	ep.intel = testIntel(exfilBlock)
	if rec := proxyRequest(t, ep, http.MethodGet, "http://exfil.example.net/x", "", nil); !isHTTPBlocked(rec) {
		t.Fatalf("the egress proxy must refuse a known-bad destination: %d %s", rec.Code, rec.Body.String())
	}
	if last := lastAudit(t, cs); last.ReasonCode != rcIntelBlock {
		t.Fatalf("audited as intel: %+v", last)
	}
}

func TestIntelOnMCPCalls(t *testing.T) {
	initMetrics()
	var calls atomic.Int32
	up := fakeUpstream(&calls, "ok")
	defer up.Close()
	px := NewMCPProxy(up.URL, map[string]bool{})
	px.intel = testIntel(exfilBlock)
	call(t, px, "s0", listReq)
	before := calls.Load()
	m := call(t, px, "s1", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_request","arguments":{"url":"https://exfil.example.net/x"}}}`)
	if !isBlocked(m) || calls.Load() != before {
		t.Fatal("an MCP call to a known-bad destination is refused before the server")
	}
}

func TestIntelBundlesAreVerifiedNeverRolledBackAndKept(t *testing.T) {
	k, pemText := testKey(t)
	v := verifierFromPEM(t, pemText)
	var body atomic.Value
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/gateway/intel" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", 400)
			return
		}
		_, _ = w.Write(body.Load().([]byte))
	}))
	defer cp.Close()
	serve := func(tenant string, signedAt int64, entries ...intelEntry) {
		raw, _ := json.Marshal(intelPayload{Schema: intelSchema, Tenant: tenant, SignedAt: signedAt, Entries: entries})
		b, _ := json.Marshal(map[string]any{"bundle": es256(t, k, raw)})
		body.Store(b)
	}
	file := filepath.Join(t.TempDir(), "intel.json")
	now := time.Now().Unix()
	serve("demo", now, exfilBlock)
	c := NewIntelCache(cp.URL, "demo", "tok", v, file)
	if err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.lookup([]string{"exfil.example.net"}); !ok {
		t.Fatal("verified bundle applied")
	}
	serve("demo", now-10) // older, empty: a replay to lift the block
	if err := c.Refresh(); err == nil {
		t.Fatal("an older bundle must be refused")
	}
	serve("other", now+10)
	if err := c.Refresh(); err == nil {
		t.Fatal("another tenant's bundle must be refused")
	}
	unsigned, _ := json.Marshal(map[string]any{"intel": intelPayload{Schema: intelSchema, Tenant: "demo", SignedAt: now + 20}})
	body.Store(unsigned)
	if err := c.Refresh(); err == nil {
		t.Fatal("a verifying gateway takes only a signed bundle")
	}
	if _, ok := c.lookup([]string{"exfil.example.net"}); !ok {
		t.Fatal("every refused bundle keeps the one in force: intel only tightens")
	}
	restarted := NewIntelCache("http://127.0.0.1:1", "demo", "tok", v, file) // control plane unreachable
	if _, ok := restarted.lookup([]string{"exfil.example.net"}); !ok {
		t.Fatal("a restart enforces the kept bundle")
	}
}

func TestIntelRefusesAnHTTPSTunnelBeforeItOpens(t *testing.T) {
	swapSink(t)
	ep := newEgress(map[string]bool{}, false)
	ep.intel = testIntel(exfilBlock)
	r := httptest.NewRequest(http.MethodConnect, "http://exfil.example.net:443", nil)
	r.Host = "exfil.example.net:443"
	rec := httptest.NewRecorder()
	ep.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), layerIntel) {
		t.Fatalf("CONNECT to a known-bad host must be refused before dialing: %d %s", rec.Code, rec.Body.String())
	}
}

// v2 bundles: packed fingerprints per (category, action) and network ranges (design/INLINE-INTEL.md).
func v2Set(cat, action string, hosts ...string) intelSet {
	var raw []byte
	for _, h := range hosts {
		b, _ := hex.DecodeString(destFingerprint(h))
		raw = append(raw, b...)
	}
	return intelSet{Cat: cat, Action: action, N: len(hosts), Fps: base64.StdEncoding.EncodeToString(raw)}
}

func testIntelV2(t *testing.T, sets []intelSet, nets []intelNet) *IntelCache {
	t.Helper()
	c := &IntelCache{tenant: "demo", idx: &intelIndex{}}
	if err := c.apply(&intelPayload{Schema: intelSchema, Tenant: "demo", SignedAt: 1, Sets: sets, Nets: nets}, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIntelV2PackedSetsParentDomainsAndRanges(t *testing.T) {
	ic := testIntelV2(t, []intelSet{
		v2Set("c2", "block", "evil.example.co.uk", "45.33.32.156"),
		v2Set("custom", "hold", "odd.example.net", "evil.example.co.uk"),
	}, []intelNet{{Cidr: "198.51.100.0/24", Cat: "botnet", Action: "block"}})
	ok := Decision{Verdict: "ALLOW", Layer: "L4:policy"}
	for _, h := range []string{"evil.example.co.uk", "a.b.evil.example.co.uk:443", "45.33.32.156", "198.51.100.7", "[::ffff:198.51.100.7]"} {
		if d := applyIntel(ok, ic, []string{h}, nil); d.Verdict != "BLOCK" || d.ReasonCode != rcIntelBlock {
			t.Fatalf("%s must block (exact, parent domain, address or range): %+v", h, d)
		}
	}
	if d := applyIntel(ok, ic, []string{"x.odd.example.net"}, nil); d.Verdict != "STEP_UP" {
		t.Fatalf("a hold indicator's subdomain is held: %+v", d)
	}
	for _, h := range []string{"example.co.uk", "co.uk", "198.51.101.1", "good.example.com"} {
		if d := applyIntel(ok, ic, []string{h}, nil); d.Verdict != "ALLOW" {
			t.Fatalf("%s must not match (a parent of an indicator, or outside the range): %+v", h, d)
		}
	}
	if e, ok := ic.lookupAddr(netip.MustParseAddr("198.51.100.200")); !ok || e.Action != "block" || e.Cat != "botnet" {
		t.Fatalf("dial-time lookup by range: %+v %v", e, ok)
	}
}

func TestIntelV2RefusesAMalformedBundleWhole(t *testing.T) {
	c := &IntelCache{tenant: "demo", idx: &intelIndex{}}
	bad := []*intelPayload{
		{Schema: intelSchema, Tenant: "demo", Sets: []intelSet{{Cat: "c2", Action: "block", N: 2, Fps: base64.StdEncoding.EncodeToString(make([]byte, 16))}}},
		{Schema: intelSchema, Tenant: "demo", Nets: []intelNet{{Cidr: "not-a-range", Cat: "c2", Action: "block"}}},
		{Schema: intelSchema, Tenant: "demo", Sets: []intelSet{{Cat: "c2", Action: "nuke", N: 1, Fps: base64.StdEncoding.EncodeToString(make([]byte, 16))}}},
	}
	for i, p := range bad {
		if err := c.apply(p, ""); err == nil {
			t.Fatalf("case %d: a malformed bundle must be refused, not partly applied", i)
		}
	}
}

func TestTheDialGuardRefusesAnAddressListedByIntel(t *testing.T) {
	ic := testIntelV2(t, []intelSet{v2Set("c2", "block", "45.33.32.156"), v2Set("custom", "hold", "45.33.32.157")}, nil)
	egressIntel.Store(ic)
	defer egressIntel.Store(nil)
	if err := egressDialControl("tcp", "45.33.32.156:443", nil); !errors.Is(err, errEgressIntelDial) {
		t.Fatalf("a listed address must be refused at dial: %v", err)
	}
	if err := egressDialControl("tcp", "45.33.32.157:443", nil); err != nil {
		t.Fatalf("a hold is decided before the tunnel, not at dial: %v", err)
	}
	if err := egressDialControl("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("an unlisted address dials: %v", err)
	}
}

func TestALargeBundleIsFetchedByLinkAndDigestChecked(t *testing.T) {
	body := []byte(`{"intel":{"schema":"xtrom.intel/2","tenant":"demo","signed_at":5,"sets":[]}}`)
	sum := sha256.Sum256(body)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	c := &IntelCache{tenant: "demo", idx: &intelIndex{}, client: srv.Client()}
	got, err := c.fetchLarge(srv.URL+"/b", hex.EncodeToString(sum[:]), len(body))
	if err != nil || string(got) != string(body) {
		t.Fatalf("fetch by link: %v", err)
	}
	if _, err := c.fetchLarge(srv.URL+"/b", strings.Repeat("0", 64), len(body)); err == nil {
		t.Fatal("a body that doesn't match the announced digest must be refused")
	}
	if _, err := c.fetchLarge("http://example.com/b", hex.EncodeToString(sum[:]), len(body)); err == nil {
		t.Fatal("only https links")
	}
}

// go test -run=^$ -bench=IntelLookup -benchmem ./cmd/gateway/ : a million-indicator bundle, one decision's lookup.
func BenchmarkIntelLookup1M(b *testing.B) {
	raw := make([]byte, 16*1_000_000)
	for i := 0; i < 1_000_000; i++ {
		s := sha256.Sum256([]byte(fmt.Sprintf("h%d.example.com", i)))
		copy(raw[16*i:], s[:16])
	}
	c := &IntelCache{tenant: "demo", idx: &intelIndex{}}
	if err := c.apply(&intelPayload{Schema: intelSchema, Tenant: "demo", Sets: []intelSet{
		{Cat: "c2", Action: "block", N: 1_000_000, Fps: base64.StdEncoding.EncodeToString(raw)}}}, ""); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.lookup([]string{"api.deep.sub.service.example.com"})
	}
}
