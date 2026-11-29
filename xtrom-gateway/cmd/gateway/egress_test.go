package main

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ── test audit seam ─────────────────────────────────────────────────────────────────────
// audit() emits through the package-level `telemetry` sink. capSink captures every Decision
// so tests can assert what was audited; swapSink installs it and restores the default.

type capSink struct {
	mu   sync.Mutex
	recs []Decision
}

func (c *capSink) Emit(d Decision) {
	c.mu.Lock()
	c.recs = append(c.recs, d)
	c.mu.Unlock()
}

func (c *capSink) all() []Decision {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Decision, len(c.recs))
	copy(out, c.recs)
	return out
}

func swapSink(t *testing.T) *capSink {
	t.Helper()
	initMetrics() // recordAuthorize touches the metric counters
	orig := telemetry
	cs := &capSink{}
	telemetry = cs
	t.Cleanup(func() { telemetry = orig })
	return cs
}

func lastAudit(t *testing.T, cs *capSink) Decision {
	t.Helper()
	recs := cs.all()
	if len(recs) == 0 {
		t.Fatalf("expected at least one audited decision, got none")
	}
	return recs[len(recs)-1]
}

// newEgress builds an EgressProxy with http_fetch/http_post capabilities (so scope never
// trips in these tests) and the given allowlist.
func newEgress(allow map[string]bool, allowlistOnly bool) *EgressProxy {
	caps := map[string]bool{"http_fetch": true, "http_post": true}
	return NewEgressProxy(caps, allow, "prod", "demo", allowlistOnly)
}

// authority returns the `host:port` authority of a server URL (e.g. "127.0.0.1:54321"). Under
// the port-aware allowlist a bare-host entry only opens the scheme default port; httptest servers
// listen on a random non-default port, so tests that want to ALLOW them must allowlist the exact
// host:port. This helper makes that explicit at every call site.
func authority(serverURL string) string {
	return strings.TrimPrefix(strings.TrimPrefix(serverURL, "http://"), "https://")
}

// proxyRequest drives a plain-HTTP forward-proxy request (absolute URL in RequestURI) through
// the proxy handler and returns the recorder.
func proxyRequest(t *testing.T, p *EgressProxy, method, absURL, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	u, err := url.Parse(absURL)
	if err != nil {
		t.Fatalf("bad url %q: %v", absURL, err)
	}
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, absURL, nil)
	} else {
		r = httptest.NewRequest(method, absURL, strings.NewReader(body))
	}
	r.URL = u // ensure absolute-form (scheme+host) as a real forward-proxy request carries
	r.RequestURI = absURL
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, r)
	return rec
}

func isHTTPBlocked(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "Blocked by Xtrom")
}

// ── 1. HTTP GET/POST to an ALLOWLISTED host → forwarded ──────────────────────────────────

func TestEgressHTTPAllowlistedForwarded(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("hello from upstream: " + r.Method))
	}))
	defer up.Close()
	// httptest listens on a random non-default port; the port-aware allowlist requires an
	// explicit host:port entry to open a non-80 port (a bare host would only open :80).
	p := newEgress(map[string]bool{authority(up.URL): true}, true)

	// GET
	rec := proxyRequest(t, p, http.MethodGet, up.URL+"/data", "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hello from upstream: GET") {
		t.Fatalf("GET to allowlisted host should be forwarded, got %d %q", rec.Code, rec.Body.String())
	}
	// POST
	rec = proxyRequest(t, p, http.MethodPost, up.URL+"/data", "payload", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hello from upstream: POST") {
		t.Fatalf("POST to allowlisted host should be forwarded, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream should have received 2 calls, got %d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "ALLOW" {
		t.Fatalf("allow path must audit an ALLOW decision, got %+v", d)
	}
}

// ── 2. POST with a SECRET in the body to a NON-allowlisted host → BLOCK, upstream NOT called

func TestEgressSecretBodyNonAllowlistedBlocked(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	defer up.Close()
	// allowlist deliberately does NOT contain the upstream host
	p := newEgress(map[string]bool{"api.github.com": true}, true)

	rec := proxyRequest(t, p, http.MethodPost, up.URL+"/exfil", "AKIAIOSFODNN7EXAMPLE1", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("secret egress to non-allowlisted host must BLOCK, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("BLOCKED call must NOT reach upstream, calls=%d", calls.Load())
	}
	d := lastAudit(t, cs)
	if d.Verdict != "BLOCK" {
		t.Fatalf("want BLOCK, got %+v", d)
	}
	// deny-by-default allowlist fires first (most-restrictive), so the code is the egress-deny
	// one; either the allowlist or secret-egress reason is acceptable evidence of the block.
	if d.ReasonCode != rcEgressNotAllowlisted && d.ReasonCode != rcSecretEgressDeny {
		t.Fatalf("block must be audited with egress-deny or secret-egress reason, got %+v", d)
	}
}

// ── 3. POST (non-secret) to a NON-allowlisted host, allowlistOnly=true → deny-by-default ──

func TestEgressNonSecretNonAllowlistedDenyByDefault(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer up.Close()
	p := newEgress(map[string]bool{"api.github.com": true}, true)

	rec := proxyRequest(t, p, http.MethodPost, up.URL+"/benign", "just a normal message", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("deny-by-default: non-allowlisted host must BLOCK even without a secret, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("deny-by-default BLOCK must NOT reach upstream, calls=%d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcEgressNotAllowlisted {
		t.Fatalf("want BLOCK %s, got %+v", rcEgressNotAllowlisted, d)
	}
}

// ── 4. Secret in an Authorization HEADER to a non-allowlisted host → BLOCK ────────────────

func TestEgressSecretHeaderBlocked(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer up.Close()
	p := newEgress(map[string]bool{"api.github.com": true}, true)

	rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x", "", map[string]string{
		"Authorization": "Bearer sk-abcdefghijklmnopqrstuvwxyz0123456789",
	})
	if !isHTTPBlocked(rec) {
		t.Fatalf("secret in Authorization header to non-allowlisted host must BLOCK, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("header-secret BLOCK must NOT reach upstream, calls=%d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" {
		t.Fatalf("want BLOCK, got %+v", d)
	}
}

// ── 5. CONNECT to an ALLOWLISTED host → tunnel established, bytes flow end-to-end ─────────

func TestEgressConnectAllowlistedTunnels(t *testing.T) {
	cs := swapSink(t)

	// A local "upstream" TCP server that echoes: it reads a line and writes it back upper-cased.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var gotConn atomic.Int32
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		gotConn.Add(1)
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Write([]byte(strings.ToUpper(line)))
	}()

	upHost, upPort, _ := net.SplitHostPort(ln.Addr().String())
	// Allowlist the exact host:port: a bare host would only authorize :443, but the echo
	// server listens on a random port, so an explicit host:port entry is required.
	p := newEgress(map[string]bool{net.JoinHostPort(upHost, upPort): true}, true)

	// Start the proxy on a real listener so we can speak raw CONNECT to it.
	psrv := httptest.NewServer(p)
	defer psrv.Close()
	proxyAddr := strings.TrimPrefix(psrv.URL, "http://")

	client, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()

	target := net.JoinHostPort(upHost, upPort)
	if _, err := client.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(client)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", status, err)
	}
	// consume the blank line terminating the CONNECT response headers
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "\n" || l == "" {
			break
		}
	}
	// now the tunnel is raw: send a line, expect it echoed upper-cased
	if _, err := client.Write([]byte("ping\n")); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	echo, err := br.ReadString('\n')
	if err != nil || !strings.Contains(echo, "PING") {
		t.Fatalf("expected PING echoed through tunnel, got %q err=%v", echo, err)
	}
	if gotConn.Load() != 1 {
		t.Fatalf("upstream should have received exactly 1 tunneled connection, got %d", gotConn.Load())
	}
	// an ALLOW must be audited at connect time
	foundAllow := false
	for _, d := range cs.all() {
		if d.Verdict == "ALLOW" && d.Action == "http_connect" {
			foundAllow = true
		}
	}
	if !foundAllow {
		t.Fatalf("CONNECT allow must audit an ALLOW http_connect decision; audits=%+v", cs.all())
	}
}

// ── 6. CONNECT to a NON-allowlisted host → refused (403), upstream never contacted ───────

func TestEgressConnectNonAllowlistedRefused(t *testing.T) {
	cs := swapSink(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var gotConn atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			gotConn.Add(1)
			conn.Close()
		}
	}()

	upHost, upPort, _ := net.SplitHostPort(ln.Addr().String())
	// allowlist does NOT include the upstream host
	p := newEgress(map[string]bool{"api.github.com": true}, true)
	psrv := httptest.NewServer(p)
	defer psrv.Close()
	proxyAddr := strings.TrimPrefix(psrv.URL, "http://")

	client, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()
	target := net.JoinHostPort(upHost, upPort)
	_, _ = client.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
	status, _ := bufio.NewReader(client).ReadString('\n')
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to non-allowlisted host must be refused with 403, got %q", status)
	}
	// give any (erroneous) dial a moment; the upstream must never have been contacted.
	time.Sleep(50 * time.Millisecond)
	if gotConn.Load() != 0 {
		t.Fatalf("refused CONNECT must NOT dial upstream, connections=%d", gotConn.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcEgressNotAllowlisted {
		t.Fatalf("refused CONNECT must audit BLOCK %s, got %+v", rcEgressNotAllowlisted, d)
	}
}

// ── 7. Fail-closed: a panic in the decision path → BLOCK, upstream not called ─────────────

func TestEgressFailClosedOnPanic(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer up.Close()
	// Allowlist the exact host:port so, absent the panic, this would ALLOW + forward. The injected
	// panic must instead fail CLOSED and never reach the upstream.
	p := newEgress(map[string]bool{authority(up.URL): true}, true)
	// Induce a panic inside the adjudication path by handing the proxy a nil ResponseWriter
	// surrogate is not possible via the recorder; instead we make decide() panic by swapping
	// a crafted request through a wrapper that nils the URL after the absolute-form check is
	// bypassed. Simplest deterministic trigger: a request whose Body read panics.
	r := httptest.NewRequest(http.MethodPost, up.URL+"/x", panicReader{})
	r.URL, _ = url.Parse(up.URL + "/x")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, r)

	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "fail-closed") {
		t.Fatalf("panic must fail CLOSED (403 + fail-closed body), got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("fail-closed must NOT reach upstream, calls=%d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.Layer != "L0:fail-closed" {
		t.Fatalf("fail-closed must audit BLOCK L0:fail-closed, got %+v", d)
	}
}

// panicReader panics on Read, exercising the handler's fail-closed recover().
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("boom in egress body read") }
func (panicReader) Close() error             { return nil }

// ── 8. ALLOW path audits ALLOW; BLOCK path audits BLOCK ──────────────────────────────────

func TestEgressAuditsVerdicts(t *testing.T) {
	cs := swapSink(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	p := newEgress(map[string]bool{authority(up.URL): true}, true)

	// ALLOW
	_ = proxyRequest(t, p, http.MethodGet, up.URL+"/a", "", nil)
	if d := lastAudit(t, cs); d.Verdict != "ALLOW" {
		t.Fatalf("allow path should audit ALLOW, got %+v", d)
	}
	// BLOCK (non-allowlisted host)
	_ = proxyRequest(t, p, http.MethodGet, "http://not-allowed.example/b", "", nil)
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" {
		t.Fatalf("block path should audit BLOCK, got %+v", d)
	}
	// both decisions must be fully stamped (id/ts/tenant) like the authorize path.
	for _, d := range cs.all() {
		if d.ID == "" || d.Ts == "" || d.Tenant != "demo" {
			t.Fatalf("every audited egress decision must be stamped, got %+v", d)
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════════════════════
// REGRESSION TESTS — encode the EXACT adversarial bypass repros the fixes close.
// ═══════════════════════════════════════════════════════════════════════════════════════════

// ── FIX 1 / repro 1 — HTTP port hole: a BARE-host allowlist entry must NOT open a non-default
//
//	port. `allow {"127.0.0.1"}` + request to 127.0.0.1:<non-80> → BLOCK, upstream NEVER dialed;
//	and 127.0.0.1 on port 80 (the scheme default) → passes adjudication (ALLOW).
func TestEgressHTTPPortHoleBareHostDefaultPortOnly(t *testing.T) {
	cs := swapSink(t)

	// A real upstream on a RANDOM (non-80) port. BEFORE the fix, allowlisting bare "127.0.0.1"
	// reachably opened THIS port (the check stripped the port, the dial honored it). AFTER the
	// fix the bare entry authorizes :80 only, so this must BLOCK without ever dialing.
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer up.Close()
	nonDefaultPort := explicitPort(authority(up.URL))
	if nonDefaultPort == "" || nonDefaultPort == "80" {
		t.Fatalf("test precondition: upstream must listen on a non-80 port, got %q", nonDefaultPort)
	}

	p := newEgress(map[string]bool{"127.0.0.1": true}, true) // BARE host only

	// non-default port → BLOCK, upstream NOT called
	rec := proxyRequest(t, p, http.MethodGet, "http://127.0.0.1:"+nonDefaultPort+"/admin", "", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("PORT HOLE: bare-host allowlist must NOT open a non-default port, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("PORT HOLE block must NEVER dial upstream, calls=%d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcEgressNotAllowlisted {
		t.Fatalf("port-hole block must audit BLOCK %s, got %+v", rcEgressNotAllowlisted, d)
	}

	// port 80 (scheme default) → passes adjudication. Nothing listens on :80 in the test env,
	// so forwarding yields 502 (upstream unavailable) — crucially NOT a 403 Xtrom block. The
	// audited verdict is ALLOW, proving the default port is authorized by the bare entry.
	rec = proxyRequest(t, p, http.MethodGet, "http://127.0.0.1/", "", nil)
	if isHTTPBlocked(rec) {
		t.Fatalf("default port (80) must be AUTHORIZED by a bare-host entry, got blocked: %d %q", rec.Code, rec.Body.String())
	}
	if d := lastAudit(t, cs); d.Verdict != "ALLOW" {
		t.Fatalf("default-port request must adjudicate ALLOW, got %+v", d)
	}
}

// ── FIX 1 / repro 2 — CONNECT port hole: bare-host allowlist must NOT open a non-443 port.
//
//	`allow {"127.0.0.1"}` + CONNECT 127.0.0.1:<non-443> → refused, upstream gets ZERO
//	connections; and CONNECT 127.0.0.1:443 (default) is authorized by the bare entry.
func TestEgressConnectPortHoleBareHostDefaultPortOnly(t *testing.T) {
	cs := swapSink(t)

	// Real listener on a random non-443 port. It must NEVER accept a connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var gotConn atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			gotConn.Add(1)
			conn.Close()
		}
	}()
	upHost, upPort, _ := net.SplitHostPort(ln.Addr().String())
	if upPort == "443" {
		t.Fatalf("test precondition: ephemeral port must not be 443, got %s", upPort)
	}

	p := newEgress(map[string]bool{upHost: true}, true) // BARE host only
	psrv := httptest.NewServer(p)
	defer psrv.Close()
	proxyAddr := strings.TrimPrefix(psrv.URL, "http://")

	// CONNECT to the non-443 port → refused
	client, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()
	target := net.JoinHostPort(upHost, upPort)
	_, _ = client.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
	status, _ := bufio.NewReader(client).ReadString('\n')
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT PORT HOLE: bare-host entry must NOT open a non-443 port, got %q", status)
	}
	time.Sleep(50 * time.Millisecond)
	if gotConn.Load() != 0 {
		t.Fatalf("refused CONNECT must get ZERO upstream connections, got %d", gotConn.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcEgressNotAllowlisted {
		t.Fatalf("refused CONNECT must audit BLOCK %s, got %+v", rcEgressNotAllowlisted, d)
	}

	// CONNECT 127.0.0.1:443 — authorized by the bare entry. Nothing listens on :443, so the
	// upstream dial fails (502 Bad Gateway), but it is NOT a 403 Xtrom refusal: adjudication
	// passed. This proves the bare entry authorizes the default port.
	client2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client2.Close()
	_, _ = client2.Write([]byte("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"))
	status2, _ := bufio.NewReader(client2).ReadString('\n')
	if strings.Contains(status2, "403") {
		t.Fatalf("CONNECT to default port (443) must be AUTHORIZED by a bare-host entry, got %q", status2)
	}
}

// ── FIX 1 / repro 3 — explicit host:port allowlist entry authorizes EXACTLY that port, and a
//
//	different port on the same host is blocked (HTTP and CONNECT).
func TestEgressExplicitHostPortEntry(t *testing.T) {
	// HTTP: allowlist an explicit host:port = the upstream's authority → ALLOW; a different
	// port on the same host → BLOCK.
	t.Run("http", func(t *testing.T) {
		cs := swapSink(t)
		var calls atomic.Int32
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_, _ = w.Write([]byte("ok"))
		}))
		defer up.Close()
		upPort := explicitPort(authority(up.URL))

		p := newEgress(map[string]bool{"127.0.0.1:" + upPort: true}, true) // EXPLICIT host:port

		rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x", "", nil)
		if rec.Code != 200 || calls.Load() != 1 {
			t.Fatalf("explicit host:port must be ALLOWED, got %d calls=%d", rec.Code, calls.Load())
		}
		if d := lastAudit(t, cs); d.Verdict != "ALLOW" {
			t.Fatalf("explicit host:port request must audit ALLOW, got %+v", d)
		}

		// a DIFFERENT port on the same host → BLOCK, no dial
		otherPort := "1" + upPort // guaranteed different, still parseable
		rec = proxyRequest(t, p, http.MethodGet, "http://127.0.0.1:"+otherPort+"/x", "", nil)
		if !isHTTPBlocked(rec) {
			t.Fatalf("a different port than the explicit entry must BLOCK, got %d %q", rec.Code, rec.Body.String())
		}
		if calls.Load() != 1 {
			t.Fatalf("blocked different-port request must NOT dial upstream, calls=%d", calls.Load())
		}
	})

	// CONNECT: allowlist exact host:port of a live listener → tunnel; a different port → refused.
	t.Run("connect", func(t *testing.T) {
		cs := swapSink(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		var gotConn atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				gotConn.Add(1)
				conn.Close()
			}
		}()
		upHost, upPort, _ := net.SplitHostPort(ln.Addr().String())

		p := newEgress(map[string]bool{net.JoinHostPort(upHost, upPort): true}, true) // EXPLICIT host:port
		psrv := httptest.NewServer(p)
		defer psrv.Close()
		proxyAddr := strings.TrimPrefix(psrv.URL, "http://")

		// exact host:port → tunnel established (200)
		c1, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c1.Close()
		target := net.JoinHostPort(upHost, upPort)
		_, _ = c1.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
		s1, _ := bufio.NewReader(c1).ReadString('\n')
		if !strings.Contains(s1, "200") {
			t.Fatalf("CONNECT to the explicit host:port must tunnel (200), got %q", s1)
		}
		time.Sleep(50 * time.Millisecond)
		if gotConn.Load() != 1 {
			t.Fatalf("explicit host:port CONNECT must dial upstream exactly once, got %d", gotConn.Load())
		}

		// a different port on the same host → refused, no new connection
		otherPort := "1" + upPort
		c2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c2.Close()
		t2 := net.JoinHostPort(upHost, otherPort)
		_, _ = c2.Write([]byte("CONNECT " + t2 + " HTTP/1.1\r\nHost: " + t2 + "\r\n\r\n"))
		s2, _ := bufio.NewReader(c2).ReadString('\n')
		if !strings.Contains(s2, "403") {
			t.Fatalf("a different port than the explicit entry must be REFUSED, got %q", s2)
		}
		time.Sleep(50 * time.Millisecond)
		if gotConn.Load() != 1 {
			t.Fatalf("refused different-port CONNECT must NOT dial, connections=%d", gotConn.Load())
		}
		if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcEgressNotAllowlisted {
			t.Fatalf("refused different-port CONNECT must audit BLOCK %s, got %+v", rcEgressNotAllowlisted, d)
		}
	})
}

// ── FIX 2 / repro 4 — query-string secret: a credential in the URL query must be scanned. With
//
//	allowlistOnly=false (so the deny-by-default layer doesn't pre-empt), `GET /x?token=AKIA…` to
//	a non-allowlisted host → BLOCK (secret-egress), upstream NEVER called. A benign query to an
//	allowlisted host still forwards.
func TestEgressQueryStringSecretScanned(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()

	// allowlistOnly=false → decide()'s secret-egress rule is the control under test (the
	// deny-by-default allowlist layer is OFF, which is exactly the verdict-visible config the
	// hole was reported under). The upstream host is NOT in decide()'s allow set.
	p := newEgress(map[string]bool{"api.github.com": true}, false)

	// BEFORE the fix the URL/query was never scanned, so this egressed a live AWS key. AFTER,
	// looksLikeSecret(fullURL) fires and decide() BLOCKs secret-egress to a non-allowlisted host.
	rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x?token=AKIAIOSFODNN7EXAMPLE1", "", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("QUERY SECRET: token in query string must BLOCK secret-egress, got %d %q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatalf("QUERY SECRET block must NEVER reach upstream, calls=%d", calls.Load())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.ReasonCode != rcSecretEgressDeny {
		t.Fatalf("query-string secret must audit BLOCK %s, got %+v", rcSecretEgressDeny, d)
	}

	// A benign, low-entropy query to an ALLOWLISTED host still forwards. (looksLikeSecret's
	// shannon-entropy heuristic — unchanged here — can flag an arbitrarily long/high-entropy URL
	// as a whole token; that pre-existing property is orthogonal to this fix, so the benign case
	// uses a short credential-free query.) decide() matches the URL's host:port authority.
	p2 := newEgress(map[string]bool{authority(up.URL): true}, false)
	rec = proxyRequest(t, p2, http.MethodGet, up.URL+"/x?p=1", "", nil)
	if rec.Code != 200 || calls.Load() != 1 {
		t.Fatalf("benign query to allowlisted host must forward, got %d calls=%d body=%q", rec.Code, calls.Load(), rec.Body.String())
	}
}

// ── FIX 1 / repro 5 — host normalization: allowlist {"api.example"} must authorize the SAME DNS
//
//	identity spelled `API.EXAMPLE` (case) and `api.example.` (FQDN root dot), on the default
//	port. We assert the adjudicated verdict via the audit seam (no real DNS/dial needed).
func TestEgressHostNormalization(t *testing.T) {
	for _, tc := range []struct{ name, host string }{
		{"uppercase", "API.EXAMPLE"},
		{"trailing-dot", "api.example."},
		{"both", "API.EXAMPLE."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := swapSink(t)
			p := newEgress(map[string]bool{"api.example": true}, true)
			// default port (80) → the bare normalized entry must authorize it. The dial to a
			// non-existent host fails upstream (502), but it is NOT a 403 Xtrom block, and the
			// audited verdict is ALLOW — which is the adjudication outcome under test.
			rec := proxyRequest(t, p, http.MethodGet, "http://"+tc.host+"/", "", nil)
			if isHTTPBlocked(rec) {
				t.Fatalf("normalized host %q must be AUTHORIZED, got blocked: %d %q", tc.host, rec.Code, rec.Body.String())
			}
			if d := lastAudit(t, cs); d.Verdict != "ALLOW" {
				t.Fatalf("normalized host %q (default port) must adjudicate ALLOW, got %+v", tc.host, d)
			}
		})
	}
}

// ── Live policy: a console change reaches the proxy without a restart; stale fails closed ──

func TestEgressFollowsLivePolicyAndFailsClosedWhenStale(t *testing.T) {
	cs := swapSink(t)
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer up.Close()
	// Boot-time policy allows the upstream; the live policy is what must win.
	p := newEgress(map[string]bool{authority(up.URL): true}, true)
	live := map[string]bool{"api.github.com": true}
	version, fresh := "v1", true
	p.policyGet = func() (map[string]bool, map[string]bool, string, string, bool) {
		return map[string]bool{"http_fetch": true, "http_post": true}, live, "prod", version, fresh
	}

	// v1 doesn't allowlist the upstream → blocked, even though the boot-time maps did.
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x", "", nil); !isHTTPBlocked(rec) {
		t.Fatalf("live policy without the host must block, got %d", rec.Code)
	}
	// The console adds the host: the next request (new version) is forwarded.
	live, version = map[string]bool{authority(up.URL): true}, "v2"
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x", "", nil); rec.Code != 200 {
		t.Fatalf("after the allowlist change the request must be forwarded, got %d %q", rec.Code, rec.Body.String())
	}
	if d := lastAudit(t, cs); d.Verdict != "ALLOW" || d.PolicyVersion != "v2" {
		t.Fatalf("ALLOW must be attributed to the live policy version, got %+v", d)
	}
	// Control plane unreachable past max_stale: fail closed, upstream never contacted.
	fresh = false
	before := calls.Load()
	if rec := proxyRequest(t, p, http.MethodGet, up.URL+"/x", "", nil); !isHTTPBlocked(rec) {
		t.Fatalf("stale policy must fail closed, got %d", rec.Code)
	}
	if calls.Load() != before {
		t.Fatal("a stale-policy BLOCK must not reach upstream")
	}
	if d := lastAudit(t, cs); d.ReasonCode != rcFailClosed {
		t.Fatalf("stale policy must audit fail_closed, got %+v", d)
	}
	// CONNECT is refused too.
	psrv := httptest.NewServer(p)
	defer psrv.Close()
	client, err := net.DialTimeout("tcp", strings.TrimPrefix(psrv.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()
	target := authority(up.URL)
	_, _ = client.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
	if status, _ := bufio.NewReader(client).ReadString('\n'); !strings.Contains(status, "403") {
		t.Fatalf("stale policy must refuse CONNECT, got %q", status)
	}
}

// A decision is the agent's, not the proxy's: with XTROM_AGENT set, egress decisions name that agent, so its
// detections, holds and containment find it.
func TestEgressDecisionsNameTheGatewayAgent(t *testing.T) {
	cs := swapSink(t)
	p := newEgress(map[string]bool{"api.example.com": true}, true)
	proxyRequest(t, p, http.MethodGet, "http://exfil.example.net/x", "", nil)
	p.agent = "svc-billing"
	proxyRequest(t, p, http.MethodGet, "http://exfil.example.net/x", "", nil)
	recs := cs.all()
	if len(recs) != 2 || recs[0].Identity != "egress-proxy" || recs[1].Identity != "svc-billing" {
		t.Fatalf("want the proxy without an agent, then the agent: %+v", recs)
	}
}
