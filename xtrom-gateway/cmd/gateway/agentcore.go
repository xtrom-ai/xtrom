package main

// Xtrom inside Amazon Bedrock AgentCore (design/AGENTCORE-INTERCEPTOR.md). AgentCore Gateway calls a REQUEST
// interceptor before Cedar policy and the target, and a RESPONSE interceptor before the result reaches the
// agent. A thin Lambda (cmd/agentcore-hook) forwards both here, so the decision is the MCP proxy's own
// (decideCall: tool integrity, live policy, MCP capabilities, taint against the session, approvals, monitor)
// and session taint lives in one place. The hook is transport: a recorded payload replays to the same verdict.
//
//	REQUEST  tools/call  → decide; blocked or held → transformedGatewayResponse (the JSON-RPC answer), so the
//	                       call never reaches Cedar or the target. Allowed → the request unchanged.
//	RESPONSE tools/call  → the result is recorded in the session as untrusted (later calls carrying it are
//	                       tainted), then passed on.
//	RESPONSE tools/list  → tool integrity: first-seen tools pinned, changed or poisoned tools quarantined.
//
// Only the interceptor may call the hook (XTROM_AGENTCORE_HOOK_CALLER, the identity of its caller token): an
// agent holding its own token must not post tool lists or results here directly. The agent is whoever signed
// AgentCore's request: its Authorization (passRequestHeaders) is verified like a direct caller's (identity-
// provider token or Xtrom token). Without caller authentication on this gateway, the gateway's own agent.
//
// AgentCore may retry an interceptor: answers are kept for 10 minutes per (phase, session, method, JSON-RPC id,
// and a hash of the request and response bodies), so a retry never makes a second decision or approval, and a
// different call that reuses an id is decided afresh. An allowed call is recorded once, when its result comes
// back, with what the result carried (as the MCP proxy records it); one whose result never comes is recorded
// without it after 2 minutes.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	hookReplayTTL  = 10 * time.Minute
	hookReplayMax  = 10000
	hookPendingTTL = 2 * time.Minute
	hookPendingMax = 10000
)

// hookPending holds allowed calls until their result arrives, so each is recorded once, with the result.
// With a shared store the call waits there too, so the RESPONSE may reach any task: whoever takes it from the
// store records it; the task that decided it keeps a local copy only to record it without a result if the
// response never comes (and the store still has it).
type hookPending struct {
	mu     sync.Mutex
	items  map[string]pendingCall
	shared *sharedState
	tenant string
}

func (h *hookPending) storeKey(k string) string {
	return h.shared.crypto.name("hook-pending", h.tenant+"\x00"+k)
}

// takeShared takes the call from the store: (decision, found, ok). ok=false: the store failed.
func (h *hookPending) takeShared(k string) (Decision, bool, bool) {
	key := h.storeKey(k)
	ctx, cancel := h.shared.ctx()
	b, err := h.shared.store.take(ctx, key)
	cancel()
	if err != nil {
		h.shared.failed(err)
		return Decision{}, false, false
	}
	if b == nil {
		return Decision{}, false, true
	}
	var d Decision
	if pb, err := h.shared.crypto.open(key, b); err != nil || json.Unmarshal(pb, &d) != nil {
		return Decision{}, false, true
	}
	return d, true, true
}

type pendingCall struct {
	at  time.Time
	dec Decision
}

func (h *hookPending) add(k string, d Decision) {
	h.mu.Lock()
	if len(h.items) >= hookPendingMax { // bounded: record the oldest without its result rather than drop it
		var oldK string
		var old time.Time
		for key, p := range h.items {
			if oldK == "" || p.at.Before(old) {
				oldK, old = key, p.at
			}
		}
		audit(h.items[oldK].dec)
		delete(h.items, oldK)
	}
	h.items[k] = pendingCall{at: time.Now(), dec: d}
	h.mu.Unlock()
	if h.shared != nil && h.shared.up() {
		b, _ := json.Marshal(d)
		key := h.storeKey(k)
		ctx, cancel := h.shared.ctx()
		h.shared.failed(h.shared.store.put(ctx, key, h.shared.crypto.seal(key, b), hookPendingTTL+time.Minute))
		cancel()
	}
}

func (h *hookPending) take(k string) (Decision, bool) {
	h.mu.Lock()
	p, ok := h.items[k]
	delete(h.items, k)
	h.mu.Unlock()
	if h.shared != nil && h.shared.up() {
		if d, found, sok := h.takeShared(k); sok {
			return d, found // whoever takes it from the store records it, exactly once
		}
	}
	return p.dec, ok
}

// sweep records calls whose result never came, without it. With a shared store, only if the store still has
// the call: if not, another task received its result and recorded it.
func (h *hookPending) sweep() {
	h.mu.Lock()
	var due []string
	var decs []Decision
	for k, p := range h.items {
		if time.Since(p.at) > hookPendingTTL {
			due, decs = append(due, k), append(decs, p.dec)
			delete(h.items, k)
		}
	}
	h.mu.Unlock()
	for i, d := range decs {
		if h.shared != nil && h.shared.up() {
			if _, found, ok := h.takeShared(due[i]); ok && !found {
				continue
			}
		}
		audit(d)
	}
}

func bodyHash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:12])
}

type hookInput struct {
	Version string `json:"interceptorInputVersion"`
	MCP     *struct {
		GatewayRequest *struct {
			Headers map[string]string `json:"headers"`
			Body    json.RawMessage   `json:"body"`
		} `json:"gatewayRequest"`
		GatewayResponse *struct {
			StatusCode  int             `json:"statusCode"`
			Body        json.RawMessage `json:"body"`
			IsStreaming bool            `json:"isStreamingResponse"`
		} `json:"gatewayResponse"`
	} `json:"mcp"`
}

type hookReplay struct {
	mu     sync.Mutex
	items  map[string]hookAnswer
	shared *sharedState // a replay reaching another task returns the first answer too
	tenant string
}

func (h *hookReplay) storeKey(k string) string {
	return h.shared.crypto.name("hook-replay", h.tenant+"\x00"+k)
}

type hookAnswer struct {
	at  time.Time
	out []byte
}

func (h *hookReplay) get(k string) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.items[k]
	if ok && time.Since(a.at) <= hookReplayTTL {
		return a.out, true
	}
	if h.shared == nil || !h.shared.up() {
		return nil, false
	}
	key := h.storeKey(k)
	ctx, cancel := h.shared.ctx()
	b, err := h.shared.store.get(ctx, key)
	cancel()
	if err != nil || b == nil {
		h.shared.failed(err)
		return nil, false
	}
	out, err := h.shared.crypto.open(key, b)
	return out, err == nil
}

func (h *hookReplay) put(k string, out []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.items) >= hookReplayMax {
		for key, a := range h.items { // drop expired; if none, drop arbitrary ones (bounded memory first)
			if time.Since(a.at) > hookReplayTTL || len(h.items) >= hookReplayMax {
				delete(h.items, key)
			}
			if len(h.items) < hookReplayMax/2 {
				break
			}
		}
	}
	h.items[k] = hookAnswer{at: time.Now(), out: out}
	if h.shared != nil && h.shared.up() {
		key := h.storeKey(k)
		ctx, cancel := h.shared.ctx()
		_, err := h.shared.store.putIfAbsent(ctx, key, h.shared.crypto.seal(key, out), hookReplayTTL)
		cancel()
		h.shared.failed(err)
	}
}

// agentcoreHost is an AgentCore gateway's own hostname: <gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com.
var agentcoreHost = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,99})\.gateway\.bedrock-agentcore\.([a-z0-9-]{1,30})\.amazonaws\.com$`)

// gatewayOf names the AgentCore gateway from the payload's Host header: "<region>/<gateway-id>", or "".
func gatewayOf(host string) string {
	m := agentcoreHost.FindStringSubmatch(strings.ToLower(strings.TrimSpace(host)))
	if m == nil {
		return ""
	}
	return m[2] + "/" + m[1]
}

// header reads a header from the interceptor payload case-insensitively.
func header(h map[string]string, name string) string {
	for k, v := range h {
		if http.CanonicalHeaderKey(k) == http.CanonicalHeaderKey(name) {
			return v
		}
	}
	return ""
}

// hookOutput builds interceptor output: either the request (allow) or a response (refuse, or the result).
func hookRequestOut(body json.RawMessage) []byte {
	b, _ := json.Marshal(map[string]any{"interceptorOutputVersion": "1.0",
		"mcp": map[string]any{"transformedGatewayRequest": map[string]any{"body": body}}})
	return b
}

func hookResponseOut(status int, body json.RawMessage) []byte {
	resp := map[string]any{"body": body}
	if status != 0 {
		resp["statusCode"] = status
	}
	b, _ := json.Marshal(map[string]any{"interceptorOutputVersion": "1.0",
		"mcp": map[string]any{"transformedGatewayResponse": resp}})
	return b
}

// agentcoreHook serves POST /v1/hooks/agentcore. inbound verifies the agent's own token from the payload; with
// inbound set, caller is the only identity that may call the hook (the interceptor's token).
func agentcoreHook(p *MCPProxy, inbound *inboundAuth, caller string) http.HandlerFunc {
	hp := *p // the same sessions, tools and policy; decisions say they came through AgentCore
	hp.mediator = "agentcore"
	var st *sharedState
	if p.shared != nil {
		st = p.shared.st
	}
	replay := &hookReplay{items: map[string]hookAnswer{}, shared: st, tenant: p.tenant}
	pending := &hookPending{items: map[string]pendingCall{}, shared: st, tenant: p.tenant}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		if inbound != nil && (caller == "" || inboundIdentity(r) != caller) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the AgentCore interceptor may call this"})
			return
		}
		pending.sweep()
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxUpstreamBody))
		var in hookInput
		if err != nil || json.Unmarshal(raw, &in) != nil || in.MCP == nil || in.MCP.GatewayRequest == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not an AgentCore MCP interceptor payload"})
			return
		}
		var msg rpcMsg
		if json.Unmarshal(in.MCP.GatewayRequest.Body, &msg) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "gatewayRequest.body is not JSON-RPC"})
			return
		}
		hdr := in.MCP.GatewayRequest.Headers
		// Who is calling: the agent's own credential, verified as on /v1/authorize and /mcp.
		agent, method := hp.agent, ""
		if inbound != nil {
			probe, _ := http.NewRequest(http.MethodPost, "/", nil)
			authz := header(hdr, "Authorization")
			probe.Header.Set("Authorization", authz)
			a, m, ok := inbound.identify(probe)
			if !ok {
				inboundRejected.Inc()
				why := "the agent's sign-in was refused (issuer, audience, client link or token type)"
				if authz == "" {
					why = "no agent sign-in reached Xtrom (enable passRequestHeaders on the interceptor)"
				}
				refused := blockedBody(msg.ID, Decision{Layer: "L0:inbound-auth", Reason: why})
				w.Header().Set("content-type", "application/json")
				_, _ = w.Write(hookResponseOut(http.StatusOK, refused))
				return
			}
			agent, method = a, m
		}
		sess := agentcoreSession(hdr)
		if agent != "" {
			sess = agent + mcpSessSep + sess
		}
		phase := "request"
		if in.MCP.GatewayResponse != nil {
			phase = "response"
		}
		call := sess + "\x00" + string(msg.ID) // pairs a call's REQUEST with its RESPONSE
		key := phase + "\x00" + sess + "\x00" + msg.Method + "\x00" + string(msg.ID) + "\x00" +
			bodyHash(in.MCP.GatewayRequest.Body)
		if in.MCP.GatewayResponse != nil { // each streamed event is its own invocation
			key += "\x00" + bodyHash(in.MCP.GatewayResponse.Body)
		}
		if out, ok := replay.get(key); ok {
			w.Header().Set("content-type", "application/json")
			_, _ = w.Write(out)
			return
		}
		var out []byte
		switch {
		case phase == "request" && msg.Method == "tools/call":
			dec, _, ok := hp.decideCall(msg, sess, agent, method, gatewayOf(header(hdr, "Host")), header(hdr, planHeader))
			if !ok {
				out = hookResponseOut(http.StatusOK, blockedBody(msg.ID, dec))
			} else {
				pending.add(call, dec) // recorded with its result by the RESPONSE interceptor
				out = hookRequestOut(in.MCP.GatewayRequest.Body)
			}
		case phase == "request":
			out = hookRequestOut(in.MCP.GatewayRequest.Body)
		case msg.Method == "tools/call":
			var tp toolCallParams
			_ = json.Unmarshal(msg.Params, &tp)
			ins, got := hp.taintResult(upstreamResp{body: in.MCP.GatewayResponse.Body, ct: "application/json"}, sess, mcpOriginTag(tp.Name))
			if dec, ok := pending.take(call); ok {
				if got {
					dec.ResultFlags, dec.ResultBytes = ins.Flags, &ins.Bytes
				}
				hp.plans.recordChoices(dec.planRef, "mcp:"+tp.Name,
					resultValues(upstreamResp{body: in.MCP.GatewayResponse.Body, ct: "application/json"}))
				audit(dec)
			}
			out = hookResponseOut(in.MCP.GatewayResponse.StatusCode, in.MCP.GatewayResponse.Body)
		case msg.Method == "tools/list" && hp.toolMode() != "off":
			filtered, fresh, ok := hp.filterToolsList(upstreamResp{body: in.MCP.GatewayResponse.Body, ct: "application/json"})
			hp.auditQuarantines(fresh, sess, hp.toolMode())
			body := json.RawMessage(filtered)
			if !ok && hp.toolMode() != "monitor" { // an unverifiable list could hand the agent unpinned tools
				body = blockedBody(msg.ID, Decision{Layer: layerToolInteg, Reason: "tools/list response could not be verified"})
			} else if !ok || hp.killed() {
				body = in.MCP.GatewayResponse.Body
			}
			out = hookResponseOut(in.MCP.GatewayResponse.StatusCode, body)
		default:
			out = hookResponseOut(in.MCP.GatewayResponse.StatusCode, in.MCP.GatewayResponse.Body)
		}
		replay.put(key, out)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write(out)
	}
}

// agentcoreSession picks the conversation a call belongs to. AgentCore Gateway passes no
// Mcp-Session-Id, so without a key every call of one agent shares one session: taint from one conversation
// holds the agent's later ones (strict, but false holds). The most specific key that arrives wins: the MCP
// session, AgentCore Runtime's session id (agents hosted on Runtime), or a conversation key the agent's client
// passes as x-xtrom-session. With none, the agent's single session, as before. The caller scopes the key under
// the verified agent, so a key can only ever narrow that agent's own sessions, never reach another's.
func agentcoreSession(hdr map[string]string) string {
	for _, h := range []string{"Mcp-Session-Id", "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id", "X-Xtrom-Session"} {
		if v := header(hdr, h); v != "" && sessionKeyRx.MatchString(v) {
			return v
		}
	}
	return "default"
}

// Opaque ids only: bounded length and charset, so a key can't smuggle separators or grow the store.
var sessionKeyRx = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
