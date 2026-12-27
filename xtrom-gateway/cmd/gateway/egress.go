// Egress-proxy interceptor — the deployment-agnostic MANDATORY-enforcement baseline (T2).
//
// An un-instrumented agent sets HTTP(S)_PROXY to point at this listener. Every outbound
// call then physically transits this proxy, which adjudicates it through the hardened
// decide() engine + a deny-by-default destination allowlist and only forwards ALLOWed
// calls. Enforcement is MANDATORY for any agent whose egress is network-forced through it.
//
// ─────────────────────────────────────────────────────────────────────────────────────
// HONESTY / THREAT-MODEL NOTES (read these before trusting the control):
//
//  1. NO TAINT / IFC AT THE WIRE. The proxy sees bytes on a socket, not the agent's
//     data-flow graph. It CANNOT establish data provenance from the wire — there is no
//     way to know whether a given byte originated from a trusted prompt or from attacker-
//     controlled tool output. Therefore it does NOT enforce taint/IFC; that is the job of
//     the SDK/MCP-instrumented path (decideMCP's cross-call tracker). On the wire we mark
//     every arg Trust="TRUSTED" *on purpose*: the proxy is not the provenance authority,
//     and a false "UNTRUSTED" would make decide()'s L3:taint/IFC rule block ALL egress for
//     the wrong reason. What the proxy DOES enforce is what IS observable at the network
//     boundary: destination allowlisting (deny-by-default), secret-egress (body + header
//     scan with looksLikeSecret), action scope, destructive patterns, and risk.
//
//  2. "MANDATORY" IS A DEPLOYMENT PROPERTY, NOT A CODE PROPERTY. This proxy is the
//     enforcement POINT; the network segmentation is the FORCE. The guarantee holds only
//     when the agent's egress is network-forced through this proxy — i.e. the deployment
//     denies all direct egress (security-group / NACL / egress firewall / netns) so the
//     proxy is the ONLY route out. If an agent can reach the internet directly, it can
//     simply not set the proxy env and bypass us. main() logs this requirement loudly at
//     boot. Verify it with a network audit; the proxy cannot verify it for you.
//
//  3. HTTPS IS ENFORCED AT THE DESTINATION-HOST LEVEL (via CONNECT), NOT THE BODY.
//     For an HTTPS target the client sends CONNECT host:port and then speaks TLS end-to-
//     end with the upstream. The proxy sees the destination HOST but NOT the (encrypted)
//     body or headers. So for HTTPS we enforce the deny-by-default destination allowlist
//     at CONNECT time — real, mandatory egress control — and refuse the tunnel for any
//     non-allowlisted host. Inspecting the HTTPS body/secrets would require TLS MITM (a CA
//     the agent trusts). That is an OPTIONAL future tier and is deliberately NOT done here.
//
// FAIL-CLOSED: any panic/error in the decision path → BLOCK. The upstream is NEVER
// contacted on a non-ALLOW verdict. That is the core guarantee, asserted by the tests.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// rcEgressNotAllowlisted — the proxy's NATIVE mandatory control: a destination host that
// is not on the allowlist is blocked outright (deny-by-default), independent of whether the
// call carries a secret. This is the one new reason code; decide()'s own codes are reused.
const rcEgressNotAllowlisted = "egress.host_not_allowlisted"

// sensitive request headers scanned for secrets on the PLAIN-HTTP path. A credential that
// rides in a header is just as much an exfil vector as one in the body.
var egressSecretHeaders = []string{"Authorization", "Cookie", "X-Api-Key", "Proxy-Authorization"}

// EgressProxy is an http.Handler that doubles as a forward proxy: it handles both plain
// absolute-URL HTTP proxy requests and HTTPS CONNECT tunnels. It captures the same policy
// config the /v1/authorize path uses so verdicts stay engine-consistent.
type EgressProxy struct {
	caps          map[string]bool
	allow         map[string]bool // destination allowlist (deny-by-default when allowlistOnly)
	normAllow     map[string]bool // normalized allowlist (lowercased, trailing-dot-stripped); keys are bare `host` and/or `host:port`
	env           string
	tenant        string
	agent         string        // XTROM_AGENT: whose traffic this proxy carries ("" → recorded as the proxy)
	intel         *IntelCache   // destination intel, enforced before forwarding or tunnelling (intel.go)
	allowlistOnly bool          // XTROM_EGRESS_ALLOWLIST_ONLY, default true → deny-by-default egress
	client        *http.Client  // forwards ALLOWed plain-HTTP requests to the real destination
	dialTimeout   time.Duration // CONNECT upstream dial timeout

	// policyGet, when set, is the LIVE policy (the same cache /v1/authorize reads), so a console
	// change to capabilities, allowlist or env reaches the proxy within the cache TTL instead of at
	// the next restart. ok=false (stale past max_stale) fails closed. nil → the boot-time maps above.
	policyGet func() (caps, allow map[string]bool, env, version string, ok bool)
	sensGet   func() map[string]int
	// monitor: the workspace has every agent in monitor (docs/design/WORKSPACE-MODE.md). Policy and
	// allowlist decisions are recorded with their real verdict and the request goes through; fail-closed
	// refusals and the cloud-metadata dial guard never loosen. nil → enforce.
	monitor func() bool
	// stopped: every agent is stopped (docs/design/STOP-ALL-AGENTS.md): no new request or tunnel, except to Xtrom's own
	// control plane, which is how an SDK behind this proxy hears of the release.
	stopped      func() bool
	controlPlane string // host[:port] of XTROM_CONTROL_PLANE_URL

	liveMu   sync.Mutex
	liveVer  string
	liveNorm map[string]bool // normalized allowlist for liveVer, rebuilt only when the version changes
}

// egressPolicy is the policy one request is adjudicated against.
type egressPolicy struct {
	caps, allow, normAllow map[string]bool
	env, version           string
	sens                   map[string]int
	ok                     bool
}

// policy resolves the policy in force for this request: live when a cache is wired, else boot-time.
func (p *EgressProxy) policy() egressPolicy {
	if p.policyGet == nil {
		return egressPolicy{caps: p.caps, allow: p.allow, normAllow: p.normAllow, env: p.env, ok: true}
	}
	caps, allow, env, version, ok := p.policyGet()
	if !ok {
		return egressPolicy{version: version}
	}
	p.liveMu.Lock()
	if p.liveNorm == nil || p.liveVer != version {
		p.liveNorm, p.liveVer = buildNormAllow(allow), version
	}
	norm := p.liveNorm
	p.liveMu.Unlock()
	var sens map[string]int
	if p.sensGet != nil {
		sens = p.sensGet()
	}
	return egressPolicy{caps: caps, allow: allow, normAllow: norm, env: env, version: version, sens: sens, ok: true}
}

// stalePolicyBlock is the fail-closed decision when the live policy is stale past max_stale.
func stalePolicyBlock(action, host, version string) Decision {
	d := egressDecision("BLOCK", "L0:fail-closed", "policy cache stale past max_stale — control plane unreachable",
		rcFailClosed, action, host)
	d.PolicyVersion = version
	return d
}

// NewEgressProxy wires the proxy from the boot-time config. The HTTP forwarding client gets
// an explicit timeout so a slow upstream can never pin an enforcement goroutine forever.
func NewEgressProxy(caps, allow map[string]bool, env, tenant string, allowlistOnly bool) *EgressProxy {
	fwdTimeout := envDuration("XTROM_EGRESS_FORWARD_TIMEOUT_MS", 30*time.Second)
	dialTimeout := envDuration("XTROM_EGRESS_DIAL_TIMEOUT_MS", 10*time.Second)
	return &EgressProxy{
		caps:          caps,
		allow:         allow,
		normAllow:     buildNormAllow(allow),
		env:           env,
		tenant:        tenant,
		allowlistOnly: allowlistOnly,
		client: &http.Client{
			Timeout:   fwdTimeout,
			Transport: newEgressTransport(dialTimeout),
			// Do NOT auto-follow redirects: a 30x to a different host would let an
			// allowlisted destination bounce egress to a non-allowlisted one without
			// re-adjudication. We hand the redirect back to the agent, which must make a
			// fresh proxied request that we adjudicate afresh.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		dialTimeout: dialTimeout,
	}
}

// ServeHTTP is the proxy entry point. The whole handler is wrapped fail-closed: any panic
// anywhere in adjudication or forwarding becomes a BLOCK (503 for plain HTTP, refused tunnel
// for CONNECT) and the upstream is never contacted on a non-ALLOW.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.stopped != nil && p.stopped() {
		target, defaultPort := r.Host, "443"
		if r.Method != http.MethodConnect {
			target, defaultPort = "", "80"
			if r.URL != nil {
				target = r.URL.Host
			}
		}
		if !p.toControlPlane(target, defaultPort) {
			p.audit(egressDecision("BLOCK", layerStopped, reasonWorkspaceStopped, rcWorkspaceStopped, r.Method, hostOnly(target)))
			writeBlockedHTTP(w, layerStopped, reasonWorkspaceStopped)
			return
		}
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// ── PLAIN HTTP (forward-proxy, absolute URL) ────────────────────────────────────────────

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// Fail-closed: a panic in body-read / adjudication / forwarding must deny, never leak a
	// readable "proceed" and never silently forward.
	defer func() {
		if rec := recover(); rec != nil {
			p.audit(egressDecision("BLOCK", "L0:fail-closed",
				fmt.Sprintf("egress proxy panic — failing closed: %v", rec), rcFailClosed, r.Method, destHostHTTP(r)))
			log.Printf("EGRESS PANIC recovered, failed closed: %v", rec)
			writeBlockedHTTP(w, "L0:fail-closed", "egress proxy internal error")
		}
	}()

	// A forward-proxy request MUST carry an absolute URL (scheme + host). A relative URL
	// means someone pointed a normal client at us, not a proxy — fail closed.
	if r.URL == nil || r.URL.Host == "" {
		dec := egressDecision("BLOCK", "L2:egress-deny", "not an absolute-form proxy request", rcEgressNotAllowlisted, r.Method, "")
		p.audit(dec)
		writeBlockedHTTP(w, dec.Layer, dec.Reason)
		return
	}

	host := destHostHTTP(r)
	fullURL := r.URL.String()
	// Adjudicate on the SAME host:port that will be dialed. For plain HTTP the default port
	// is 80 unless the URL carries an explicit one. A bare-host allowlist entry authorizes
	// ONLY this default port; a non-default port needs an explicit host:port entry.
	port := explicitPort(r.URL.Host)
	if port == "" {
		port = "80"
	}
	hostPort := net.JoinHostPort(normHost(host), port)

	// 1. Read + buffer the body under the same cap the /v1/authorize path uses, so a huge
	//    upload can't exhaust memory. The cap is enforced BEFORE we scan or forward.
	body, tooBig := readEgressBody(r)
	if tooBig {
		dec := egressDecision("BLOCK", "L0:fail-closed", "request body exceeds cap", rcFailClosed, r.Method, host)
		p.audit(dec)
		writeBlockedHTTP(w, dec.Layer, dec.Reason)
		return
	}

	// 2. Build the Req. Action from method; one "url" arg carrying the full URL + host.
	//    Trust="TRUSTED" on purpose (see honesty note #1 — no wire provenance). Secret is
	//    set if the body, the request-TARGET (path + query + any userinfo), OR any sensitive
	//    header looks like a credential, so decide()'s secret-egress rule can fire.
	//    We scan RequestURI()+userinfo, NOT the scheme://host:port authority: the host:port is a
	//    DESTINATION governed by the allowlist, not a payload, and folding it into the shannon
	//    heuristic made the verdict depend on the host's spelling — e.g. a high-entropy ephemeral
	//    port could tip a benign URL over the threshold (a non-deterministic false positive).
	//    RequestURI() still carries the `?token=AKIA…` query-string exfil vector; userinfo still
	//    carries `user:secret@host`.
	action := egressAction(r.Method)
	scanURL := r.URL.RequestURI()
	if u := r.URL.User; u != nil {
		scanURL += " " + u.String()
	}
	secret := looksLikeSecretEncoded(string(body)) || looksLikeSecretEncoded(scanURL) || headersLookSecret(r.Header)
	req := Req{
		Identity: "egress-proxy",
		Action:   action,
		Args: map[string]Arg{
			"url": {Trust: "TRUSTED", Secret: secret, Value: fullURL, Host: host},
		},
	}

	// 3a. Deny-by-default destination allowlist — the proxy's NATIVE mandatory control.
	//     Blocks ALL egress to non-allowlisted host:port pairs, not just secret-bearing calls.
	//     Port-aware + fail-closed: a bare-host entry only opens the default port (80);
	//     a non-default port requires an explicit host:port allowlist entry.
	pol := p.policy()
	if !pol.ok {
		dec := stalePolicyBlock(action, host, pol.version)
		p.audit(dec)
		writeBlockedHTTP(w, dec.Layer, dec.Reason)
		return
	}
	allowlistVerdict := "ALLOW"
	if p.allowlistOnly && !allowedIn(pol.normAllow, normHost(host), port, "80") {
		allowlistVerdict = "BLOCK"
	}
	// 3b. Engine-consistent enforcement: secret-egress / scope / destructive / risk.
	engineDec := decideWith(req, pol.caps, pol.allow, pol.env, pol.sens)
	if engineDec.PolicyVersion == "" {
		engineDec.PolicyVersion = pol.version
	}

	// 3c. Most-restrictive-wins: ALLOW only if BOTH the allowlist AND decide() allow.
	final := engineDec
	if allowlistVerdict == "BLOCK" {
		// The allowlist denial is the proxy's own verdict; surface it with the new code.
		final = egressDecision("BLOCK", "L2:egress-deny", "destination host not on egress allowlist",
			rcEgressNotAllowlisted, action, host)
	} else if engineDec.Verdict != "ALLOW" {
		final = engineDec // decide()'s block/step-up wins over an allowlist ALLOW
	}
	final.Action = action
	// Known-bad destinations, inline (intel.go). A raw proxy has no one to ask, so an intel hold refuses too.
	final = applyIntel(final, p.intel, []string{host}, pol.allow)

	// 4 / 5. Forward ONLY on ALLOW. On BLOCK/STEP_UP the upstream is NEVER contacted (unless the workspace
	// is in monitor: then it is recorded as a would-block and forwarded).
	if p.monitor != nil && p.monitor() && !enforcedInMonitor(final.ReasonCode) {
		final.Mode = "monitor"
	}
	if final.Verdict != "ALLOW" && final.Mode != "monitor" {
		p.audit(final)
		writeBlockedHTTP(w, final.Layer, final.Reason)
		return
	}
	p.audit(final)
	p.forward(w, r, body, host, hostPort)
}

// forward streams an ALLOWed request to the real destination and relays the response. It is
// only ever reached after a verdict of ALLOW. On any upstream error it returns 502 — it
// never silently "succeeds" and never retries to a different host.
func (p *EgressProxy) forward(w http.ResponseWriter, r *http.Request, body []byte, host, adjudicated string) {
	outReq, err := http.NewRequest(r.Method, r.URL.String(), strings.NewReader(string(body))) // #nosec G704 -- see forward(): ALLOW-only, dial target re-asserted
	if err != nil {
		writeBlockedHTTP(w, "L0:fail-closed", "could not construct upstream request")
		return
	}
	// DEFENSE-IN-DEPTH: re-derive the host:port from the EXACT URL being dialed and assert it
	// equals the host:port we adjudicated. If they differ (any future check/dial drift), fail
	// CLOSED — never dial. The HTTP client dials outReq.URL.Host, so that is the ground truth.
	if dialHP := dialHostPort(outReq.URL, "80"); dialHP != adjudicated {
		p.audit(egressDecision("BLOCK", "L0:fail-closed",
			"dial target "+dialHP+" does not match adjudicated "+adjudicated, rcFailClosed, r.Method, host))
		writeBlockedHTTP(w, "L0:fail-closed", "dial-target mismatch — refusing to forward")
		return
	}
	copyHeaders(outReq.Header, r.Header)
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := p.client.Do(outReq) // #nosec G704 -- forward proxy by design: reached only on ALLOW, host:port re-asserted above, metadata IPs refused at dial
	if err != nil {
		if errors.Is(err, errEgressIntelDial) {
			p.audit(egressDecision("BLOCK", layerIntel, "the address "+host+" resolves to is listed by threat intel", rcIntelBlock, r.Method, host))
			writeBlockedHTTP(w, layerIntel, "the destination resolves to an address listed by threat intel")
			return
		}
		if why, refused := egressDialRefused(err); refused {
			p.audit(egressDecision("BLOCK", "L2:egress-deny", why.Error(), rcEgressNotAllowlisted, r.Method, host))
			writeBlockedHTTP(w, "L2:egress-deny", why.Error())
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// ── HTTPS via CONNECT (tunnel; host visible, body opaque) ────────────────────────────────

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	// On CONNECT a panic must refuse the tunnel, never establish it.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("EGRESS CONNECT PANIC recovered, refusing tunnel: %v", rec)
			http.Error(w, "⛔ Blocked by Xtrom [L0:fail-closed]: egress proxy internal error", http.StatusForbidden)
		}
	}()

	target := r.Host // "host:port" for CONNECT
	if target == "" {
		target = r.URL.Host
	}
	host := hostOnly(target)
	// Adjudicate on the SAME host:port that will be dialed. CONNECT default port is 443. A
	// bare-host allowlist entry authorizes ONLY :443; any other port needs an explicit
	// host:port entry. normalizePort() below produces the exact dial string we re-assert on.
	port := explicitPort(target)
	if port == "" {
		port = "443"
	}
	adjudicated := net.JoinHostPort(normHost(host), port)

	// The live policy in force; stale past max_stale → refuse the tunnel (fail closed).
	pol := p.policy()
	if !pol.ok {
		dec := stalePolicyBlock("http_connect", host, pol.version)
		p.audit(dec)
		http.Error(w, "⛔ Blocked by Xtrom [L0:fail-closed]: policy unavailable", http.StatusForbidden)
		return
	}
	// Deny-by-default at the destination host:port level (the real, mandatory HTTPS control).
	if p.allowlistOnly && !allowedIn(pol.normAllow, normHost(host), port, "443") {
		dec := egressDecision("BLOCK", "L2:egress-deny", "CONNECT to non-allowlisted host:port refused",
			rcEgressNotAllowlisted, "http_connect", host)
		if p.monitor != nil && p.monitor() {
			dec.Mode = "monitor"
			p.audit(dec) // a would-block: the tunnel opens (the metadata dial guard below still applies)
		} else {
			p.audit(dec)
			http.Error(w, "⛔ Blocked by Xtrom [L2:egress-deny]: destination host not on egress allowlist", http.StatusForbidden)
			return // upstream is NEVER dialed on a refused tunnel
		}
	}

	// Known-bad destinations, inline (intel.go): refused before the tunnel opens (a hold too: no one to ask).
	if dec := applyIntel(egressDecision("ALLOW", "L4:policy", "", "", "http_connect", host), p.intel,
		[]string{host}, pol.allow); dec.Verdict != "ALLOW" {
		if p.monitor != nil && p.monitor() {
			dec.Mode = "monitor"
			p.audit(dec)
		} else {
			p.audit(dec)
			http.Error(w, "⛔ Blocked by Xtrom ["+dec.Layer+"]: "+dec.Reason, http.StatusForbidden)
			return
		}
	}

	// Allowed: hijack the client conn, dial upstream, splice bidirectionally. We audit the
	// ALLOW at connect time; we cannot see anything inside the TLS stream after this.
	hij, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "⛔ Blocked by Xtrom [L0:fail-closed]: proxy cannot hijack connection", http.StatusInternalServerError)
		return
	}
	dialTarget := normalizePort(target)
	// DEFENSE-IN-DEPTH: re-derive host:port from the EXACT string about to be dialed and assert
	// it equals the adjudicated host:port. Any divergence → fail CLOSED, never dial.
	if dialHP := dialHostPort(nil, "443", dialTarget); dialHP != adjudicated {
		p.audit(egressDecision("BLOCK", "L0:fail-closed",
			"CONNECT dial target "+dialHP+" does not match adjudicated "+adjudicated, rcFailClosed, "http_connect", host))
		http.Error(w, "⛔ Blocked by Xtrom [L0:fail-closed]: dial-target mismatch — refusing tunnel", http.StatusForbidden)
		return
	}
	upstream, err := newEgressDialer(p.dialTimeout).Dial("tcp", dialTarget) // #nosec G704 -- allowlist-adjudicated CONNECT target; metadata IPs refused at dial
	if err != nil {
		if errors.Is(err, errEgressIntelDial) {
			p.audit(egressDecision("BLOCK", layerIntel, "the address "+host+" resolves to is listed by threat intel", rcIntelBlock, "http_connect", host))
			http.Error(w, "⛔ Blocked by Xtrom ["+layerIntel+"]: the destination resolves to an address listed by threat intel", http.StatusForbidden)
			return
		}
		if why, refused := egressDialRefused(err); refused {
			p.audit(egressDecision("BLOCK", "L2:egress-deny", why.Error(), rcEgressNotAllowlisted, "http_connect", host))
			http.Error(w, "⛔ Blocked by Xtrom [L2:egress-deny]: "+why.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "⛔ Blocked by Xtrom [L2:egress-deny]: upstream dial failed", http.StatusBadGateway)
		return
	}
	clientConn, _, err := hij.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	p.audit(egressDecision("ALLOW", "L4:policy", "CONNECT tunnel to allowlisted host", rcAllowWithinPolicy, "http_connect", host))

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go spliceAndClose(upstream, clientConn)
	spliceAndClose(clientConn, upstream)
}

func spliceAndClose(dst io.WriteCloser, src io.Reader) {
	_, _ = io.Copy(dst, src)
	dst.Close()
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────

// toControlPlane: target (host[:port]) is exactly the control plane's host and port. It still goes through policy.
func (p *EgressProxy) toControlPlane(target, defaultPort string) bool {
	if p.controlPlane == "" || target == "" {
		return false
	}
	at := func(hostport, port string) string {
		if e := explicitPort(hostport); e != "" {
			port = e
		}
		return normHost(hostOnly(hostport)) + ":" + port
	}
	return at(target, defaultPort) == at(p.controlPlane, "443")
}

// urlHostPort is a URL's host[:port], or "".
func urlHostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// egressAction maps an HTTP method onto the engine's action vocabulary. Read-ish methods
// are http_fetch; mutating methods are http_post — both are egress + sink actions in the
// engine, so secret-egress / scope / risk all apply identically to the authorize path.
func egressAction(method string) string {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return "http_fetch"
	default: // POST/PUT/PATCH/DELETE/…
		return "http_post"
	}
}

// egressDecision builds a Decision in the same shape decide() produces (so audit/metrics
// consumers see a uniform record), stamping the destination host as `dest` so the control
// plane's lateral-movement detector sees the proxy's reach. Identity is the proxy until audit() names the agent.
func egressDecision(verdict, layer, reason, code, action, host string) Decision {
	return Decision{
		Verdict:    verdict,
		Layer:      layer,
		Reason:     reason,
		ReasonCode: code,
		Action:     action,
		Identity:   "egress-proxy",
		Dest:       host,
	}
}

// audit stamps the shared decision fields and emits through the SAME audit()/telemetry seam
// the authorize path uses, then records the verdict in the shared metrics.
func (p *EgressProxy) audit(d Decision) {
	start := time.Now()
	d.ID = newDecisionID(time.Now())
	d.Ts = time.Now().UTC().Format(time.RFC3339)
	d.Tenant = p.tenant
	if p.agent != "" {
		d.Identity = p.agent // the agent whose traffic this is, so its detections, holds and containment find it
	}
	if d.Dest != "" {
		// Proxy-native verdicts (allowlist deny, CONNECT) know only the destination host.
		allow := p.allow
		if pol := p.policy(); pol.ok {
			allow = pol.allow
		}
		d = withTarget(d, map[string]Arg{"host": {Value: d.Dest}}, allow)
		d.ArgNames = nil // "host" above is a stand-in for the destination, not an argument the call passed
	}
	audit(d)
	recordAuthorize(d.Verdict, start)
}

// readEgressBody reads + buffers the request body under maxBodyBytes (the same cap the
// /v1/authorize path enforces). Returns (body, tooBig). tooBig=true means the cap was hit.
func readEgressBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, false
	}
	// +1 so a body exactly at the cap is distinguishable from one that overflows it.
	limited := io.LimitReader(r.Body, maxBodyBytes+1)
	b, err := io.ReadAll(limited)
	if err != nil {
		return nil, false
	}
	if int64(len(b)) > maxBodyBytes {
		return nil, true
	}
	return b, false
}

// headersLookSecret scans the sensitive request headers for credential-shaped values.
func headersLookSecret(h http.Header) bool {
	for _, name := range egressSecretHeaders {
		for _, v := range h.Values(name) {
			if v != "" && looksLikeSecretEncoded(v) {
				return true
			}
			// An Authorization/Cookie header carrying ANY non-trivial bearer value is a
			// credential by definition even if looksLikeSecret's entropy heuristic misses
			// it; treat a populated Authorization/Proxy-Authorization as a secret.
			if v != "" && (name == "Authorization" || name == "Proxy-Authorization") {
				return true
			}
		}
	}
	return false
}

// destHostHTTP extracts the destination host from a plain-HTTP proxy request (absolute URL).
func destHostHTTP(r *http.Request) string {
	if r.URL != nil && r.URL.Host != "" {
		return hostOnly(r.URL.Host)
	}
	return hostOnly(r.Host)
}

// hostOnly strips a trailing :port from a host[:port], leaving the bare host so it can be
// matched against the allowlist (which stores bare hostnames). IPv6 literals keep brackets.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// normalizePort ensures a CONNECT target has an explicit port (default 443 for HTTPS) so
// net.Dial always gets host:port.
func normalizePort(hostport string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, "443")
}

// normHost normalizes a DNS host for allowlist comparison: lowercase + strip a single trailing
// root dot. DNS host identity is case-insensitive and FQDN-root-dot-insensitive, so this is a
// correctness fix (matching the same host two legitimate ways), NOT a loosening. IPv6 literals
// have no case/dot semantics but are unaffected (no uppercase, no trailing dot).
func normHost(host string) string {
	host = strings.ToLower(host)
	if len(host) > 1 && strings.HasSuffix(host, ".") {
		host = host[:len(host)-1]
	}
	return host
}

// explicitPort returns the port component of a host[:port] ONLY if one is explicitly present,
// else "". Used to distinguish "client gave a port" from "use the scheme default".
func explicitPort(hostport string) string {
	if _, port, err := net.SplitHostPort(hostport); err == nil {
		return port
	}
	return ""
}

// buildNormAllow builds the normalized allowlist set ONCE from the raw allowlist. Each entry is
// supported in two forms: a bare `host` (authorizes the scheme default port only) and an
// explicit `host:port`. Both the host part and bare-host entries are lowercased + trailing-dot-
// stripped so comparison is scheme-correct and case/FQDN-dot-insensitive.
func buildNormAllow(allow map[string]bool) map[string]bool {
	m := make(map[string]bool, len(allow))
	for entry := range allow {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if h, port, err := net.SplitHostPort(e); err == nil {
			// explicit host:port entry → normalize host, keep the port
			m[net.JoinHostPort(normHost(h), port)] = true
		} else {
			// bare host entry → authorizes the scheme default port only
			m[normHost(e)] = true
		}
	}
	return m
}

// allowed implements the port-aware, fail-closed allowlist decision on the SAME host:port that
// will be dialed:
//
//	allowed = normAllow[host:port] OR (port == defaultPort AND normAllow[host])
//
// A bare-host allowlist entry authorizes ONLY the scheme default port; a non-default port
// requires an explicit host:port entry. host is expected already-normalized (normHost).
func allowedIn(normAllow map[string]bool, host, port, defaultPort string) bool {
	if normAllow[net.JoinHostPort(host, port)] {
		return true
	}
	return port == defaultPort && normAllow[host]
}

// dialHostPort re-derives the normalized host:port from the EXACT target about to be dialed, for
// the defense-in-depth dial-target assertion. For the HTTP path pass the URL (raw takes
// precedence is nil); for CONNECT pass a nil URL and the explicit dial string in raw. Returns a
// normalized `host:port` using defaultPort when no explicit port is present.
func dialHostPort(u *url.URL, defaultPort string, raw ...string) string {
	var hostport string
	switch {
	case len(raw) > 0 && raw[0] != "":
		hostport = raw[0]
	case u != nil:
		hostport = u.Host
	}
	host := hostOnly(hostport)
	port := explicitPort(hostport)
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(normHost(host), port)
}

// copyHeaders copies all header values from src to dst, skipping hop-by-hop headers that
// must not be forwarded by a proxy (RFC 7230 §6.1).
func copyHeaders(dst, src http.Header) {
	hopByHop := map[string]bool{
		"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
		"Proxy-Authorization": true, "Te": true, "Trailer": true,
		"Transfer-Encoding": true, "Upgrade": true, "Proxy-Connection": true,
	}
	for k, vs := range src {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// writeBlockedHTTP returns the synthetic deny response on the plain-HTTP path, mirroring the
// MCP writeBlocked spirit: a clear "⛔ Blocked by Xtrom [layer]: reason" body. 403 for all
// non-ALLOW verdicts — an agent must never read a block as "proceed".
func writeBlockedHTTP(w http.ResponseWriter, layer, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("⛔ Blocked by Xtrom [" + layer + "]: " + reason + "\n"))
}

// compile-time guard that EgressProxy satisfies http.Handler.
var _ http.Handler = (*EgressProxy)(nil)
