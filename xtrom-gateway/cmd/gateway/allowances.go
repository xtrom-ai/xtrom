// Approvals that work (design/APPROVAL-ALLOWANCES.md).
//
// The engine holds some calls for a human (STEP_UP). Before this, the gateway answered every hold
// exactly like a block, and a console approval never reached enforcement: the agent's retry was
// held again. Now an approval can carry a scope and becomes an ALLOWANCE. The control plane serves
// each agent's live allowances as a signed bundle (GET /v1/allowance-bundle, same signer and envelope
// as policy bundles, its own schema). When the engine says STEP_UP and a live allowance covers the
// call, the call runs, audited as layer L4:approval / reason approval.allowance with the allowance id.
//
// Never weaker than a human click:
//   - consulted only after STEP_UP, so a BLOCK is never converted;
//   - only for holds a human can answer for a flow (COVERABLE);
//   - same tool, same destination, and the same or cleaner data;
//   - every allowance expires, and a `call` allowance is single use;
//   - fail closed: an invalid, unsigned (when verifying), older or stale bundle → no allowances.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	allowanceSchema    = "xtrom.allowances/1"
	rcApprovalAllow    = "approval.allowance"
	rcContextTaintStep = "ifc.context_tainted_stepup"
	layerApproval      = "L4:approval"
)

// coverable lists the holds an allowance may answer, and the scopes each may take. A probabilistic
// score (risk.elevated_stepup) has no stable "same call" identity, so it is never covered.
var coverable = map[string]map[string]bool{
	"ifc.untrusted_content_stepup": {"call": true, "session": true, "window": true},
	rcContextTaintStep:             {"call": true, "session": true, "window": true},
	rcDestructiveStepup:            {"call": true, "session": true, "window": true},
	rcTransferThresholdStep:        {"call": true},
	rcSecretToSinkStepup:           {"call": true},
	rcPIIEgressStepup:              {"call": true},                                  // personal data: each call carries different data
	rcAgentHeld:                    {"call": true},                                  // a SOC hold: one exact call at a time
	rcIntelHold:                    {"call": true, "session": true, "window": true}, // that destination
}

var dataRank = map[string]int{"clean": 0, "context": 1, "untrusted": 2}
var scopeOrder = map[string]int{"call": 0, "session": 1, "window": 2}

type allowance struct {
	ID         string  `json:"id"`
	Action     string  `json:"action"`
	Scope      string  `json:"scope"`
	DestFp     string  `json:"dest_fp"`
	Data       string  `json:"data"`
	ReasonCode string  `json:"reason_code"`
	SessionID  string  `json:"session_id"`
	CallFp     string  `json:"call_fp"`
	ExpiresAt  float64 `json:"expires_at"`
	UsesLeft   *int    `json:"uses_left,omitempty"` // call scope; absent → 1
	RevokedAt  float64 `json:"revoked_at,omitempty"`
}

type allowancePayload struct {
	Schema     string      `json:"schema"`
	Tenant     string      `json:"tenant"`
	Agent      string      `json:"agent"`
	SignedAt   int64       `json:"signed_at"`
	Allowances []allowance `json:"allowances"`
}

// hold is what the engine's STEP_UP decision says about the call it held. DestFp is the destination
// KEY: to_fp, every destination the call names (recipients and hosts), never just the primary host.
type hold struct {
	Action, ReasonCode, DestFp, SessionID, CallFp string
	Tainted, ContextTainted                       bool
	// CallOnly: an untrusted deciding value other than the destination (docs/design/APPROVAL-INTEGRITY.md): only an
	// approval of this exact call covers it, never a session or window approval.
	CallOnly bool
}

func dataCondition(h hold) string {
	switch {
	case h.Tainted:
		return "untrusted"
	case h.ContextTainted:
		return "context"
	}
	return "clean"
}

// matchAllowance returns the live allowance covering h, narrowest scope first (so a single-use
// `call` allowance is spent before a wider one is relied on), or nil. `spent` holds call allowances
// already used by this gateway since the last bundle.
func matchAllowance(list []allowance, h hold, now time.Time, spent map[string]bool) *allowance {
	scopes, ok := coverable[h.ReasonCode]
	if !ok {
		return nil
	}
	cond := dataRank[dataCondition(h)]
	sorted := append([]allowance(nil), list...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if scopeOrder[sorted[i].Scope] != scopeOrder[sorted[j].Scope] {
			return scopeOrder[sorted[i].Scope] < scopeOrder[sorted[j].Scope]
		}
		return sorted[i].ID < sorted[j].ID
	})
	nowF := float64(now.UnixNano()) / 1e9
	for i := range sorted {
		a := &sorted[i]
		if a.RevokedAt != 0 || a.ExpiresAt <= nowF || a.Action != h.Action || !scopes[a.Scope] {
			continue
		}
		if h.CallOnly && a.Scope != "call" {
			continue
		}
		rank, known := dataRank[a.Data]
		if !known || rank < cond {
			continue // an allowance covers the same or cleaner data, never dirtier
		}
		switch a.Scope {
		case "call":
			if h.CallFp != "" && a.CallFp == h.CallFp && !spent[a.ID] && (a.UsesLeft == nil || *a.UsesLeft > 0) {
				return a
			}
		case "session":
			if a.DestFp != "" && a.DestFp == h.DestFp && a.SessionID != "" && a.SessionID == h.SessionID {
				return a
			}
		case "window":
			if a.DestFp != "" && a.DestFp == h.DestFp {
				return a
			}
		}
	}
	return nil
}

// AllowanceCache holds one agent's live allowances from the signed bundle.
type AllowanceCache struct {
	tenant, agent, cpURL, token string
	ttl, maxStale               time.Duration
	verifier                    policyVerifier // nil only when unsigned policy is explicitly allowed (local dev)
	httpClient                  *http.Client

	mu       sync.Mutex
	items    []allowance
	signedAt int64
	lastOK   time.Time
	spent    map[string]bool

	refreshing atomic.Bool
	lastKickNs atomic.Int64

	spendClient *http.Client
	spend       func(id string) bool // tests: replaces the control-plane call
}

func NewAllowanceCache(cpURL, tenant, agent, token string, ttl, maxStale time.Duration, v policyVerifier) *AllowanceCache {
	return &AllowanceCache{tenant: tenant, agent: agent, cpURL: cpURL, token: token, ttl: ttl, maxStale: maxStale,
		verifier: v, httpClient: newCPClient(5 * time.Second), spent: map[string]bool{}, // never follows a redirect with the token
		spendClient: newCPClient(2 * time.Second)} // on the hot path of an approved call: short
}

var errAllowanceBundle = errors.New("allowance bundle rejected")

// verifyAllowanceBundle checks the envelope like a policy bundle (alg, pinned kid, signature over the
// exact payload bytes), then the payload's own schema, tenant/agent and rollback guard.
func verifyAllowanceBundle(v policyVerifier, sb *signedBundle, tenant, agent string, minSignedAt int64) (*allowancePayload, error) {
	raw, err := verifyEnvelope(v, sb)
	if err != nil {
		return nil, err
	}
	var p allowancePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("allowance payload: %w", err)
	}
	if p.Schema != allowanceSchema { // a signed POLICY payload can't be replayed as allowances
		return nil, fmt.Errorf("unsupported allowance schema %q", p.Schema)
	}
	if p.Tenant != tenant || p.Agent != agent {
		return nil, fmt.Errorf("allowance bundle is for %s/%s, not %s/%s", p.Tenant, p.Agent, tenant, agent)
	}
	if p.SignedAt < minSignedAt {
		return nil, fmt.Errorf("allowance bundle is older than the one in force (%d < %d)", p.SignedAt, minSignedAt)
	}
	return &p, nil
}

// Refresh fetches and verifies the bundle. On any failure the previous bundle stays until it goes
// stale (maxStale), after which no allowance applies.
func (c *AllowanceCache) Refresh() error {
	u := strings.TrimRight(c.cpURL, "/") + "/v1/allowance-bundle?agent=" + url.QueryEscape(c.agent)
	// The host is the configured control plane; the agent is a validated name, query-escaped (from the LLM guard,
	// one the operator listed). Never a caller-chosen destination.
	req, err := http.NewRequest(http.MethodGet, u, nil) // #nosec G704 -- fixed control-plane URL; agent query-escaped
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("x-xtrom-api-version", apiVersion)
	resp, err := c.httpClient.Do(req) // #nosec G704 -- fixed control-plane URL; agent query-escaped
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("allowance bundle: control plane returned %s", resp.Status)
	}
	body, err := readCPBody(resp)
	if err != nil {
		return err
	}
	var env struct {
		Bundle *signedBundle `json:"bundle"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return err
	}
	c.mu.Lock()
	minAt := c.signedAt
	c.mu.Unlock()
	p, err := verifyAllowanceBundle(c.verifier, env.Bundle, c.tenant, c.agent, minAt)
	if err != nil {
		return fmt.Errorf("%w: %v", errAllowanceBundle, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items, c.signedAt, c.lastOK = p.Allowances, p.SignedAt, time.Now()
	live := map[string]bool{}
	for _, a := range p.Allowances {
		live[a.ID] = true
	}
	for id := range c.spent { // forget spends the control plane has caught up on
		if !live[id] {
			delete(c.spent, id)
		}
	}
	return nil
}

// KickRefresh starts a background refresh (single-flight, spaced like the policy cache's).
func (c *AllowanceCache) KickRefresh() {
	now := time.Now().UnixNano()
	if now-c.lastKickNs.Load() < int64(minKickGap) || !c.refreshing.CompareAndSwap(false, true) {
		return
	}
	c.lastKickNs.Store(now)
	go func() {
		defer c.refreshing.Store(false)
		_ = c.Refresh()
	}()
}

func (c *AllowanceCache) StartBackgroundRefresh(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(c.ttl)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = c.Refresh()
			}
		}
	}()
}

// Use returns the allowance covering h, or nil when nothing covers the call or the bundle is stale (fail
// closed: a hold stays a hold). A single-use `call` allowance is spent at the control plane first
// (spendOnline): only if that conditional spend succeeds does the call run, so it runs once across every
// gateway, replica and restart. Already spent, or the control plane unreachable → nil.
func (c *AllowanceCache) Use(h hold, now time.Time) *allowance {
	if c == nil || h.ReasonCode == "" {
		return nil
	}
	c.mu.Lock()
	if c.lastOK.IsZero() || now.Sub(c.lastOK) > c.maxStale {
		c.mu.Unlock()
		return nil
	}
	a := matchAllowance(c.items, h, now, c.spent)
	if a != nil && a.Scope == "call" {
		c.spent[a.ID] = true // never tried twice here, whatever the control plane answers
	}
	c.mu.Unlock()
	if a != nil && a.Scope == "call" && !c.spendOnline(a.ID) {
		return nil
	}
	return a
}

// Peek reports the allowance that would cover h, spending nothing (the LLM guard's dry run). nil when nothing covers
// it or the bundle is stale.
func (c *AllowanceCache) Peek(h hold, now time.Time) *allowance {
	if c == nil || h.ReasonCode == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastOK.IsZero() || now.Sub(c.lastOK) > c.maxStale {
		return nil
	}
	return matchAllowance(c.items, h, now, c.spent)
}

// spendOnline spends a single-use allowance at the control plane. true only on its explicit "spent".
func (c *AllowanceCache) spendOnline(id string) bool {
	if c.spend != nil {
		return c.spend(id)
	}
	body, _ := json.Marshal(map[string]string{"id": id, "agent": c.agent})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(c.cpURL, "/")+"/v1/gateway/allowance-spend",
		bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("content-type", "application/json")
	req.Header.Set("x-xtrom-api-version", apiVersion)
	resp, err := c.spendClient.Do(req)
	if err != nil {
		return false
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var out struct {
		Spent bool `json:"spent"`
	}
	b, err := readCPBody(resp)
	return err == nil && json.Unmarshal(b, &out) == nil && out.Spent
}

// applyAllowance turns a held decision into an audited ALLOW when an allowance covers it. A decision
// that isn't STEP_UP is returned unchanged.
func applyAllowance(dec Decision, c *AllowanceCache, h hold) Decision {
	if dec.Verdict != "STEP_UP" || c == nil {
		return dec
	}
	a := c.Use(h, time.Now())
	if a == nil {
		c.KickRefresh() // a retry after an approval shouldn't wait a full TTL for the new bundle
		return dec
	}
	dec.Verdict, dec.Layer = "ALLOW", layerApproval
	dec.Reason = "covered by approval " + a.ID + " (" + a.Scope + ")"
	dec.ReasonCode, dec.AllowanceID = rcApprovalAllow, a.ID
	return dec
}

// ── call fingerprint ──
// "Approve this exact call" needs to recognise the retry without arguments leaving the host. The
// gateway sends an HMAC of the canonical tool name + arguments under a key only it holds; the
// control plane stores it as an opaque token. Replicas behind one load balancer share
// XTROM_CALL_FP_KEY so a retry that lands elsewhere still matches; without it each process
// generates its own key (a `call` approval then only matches on the replica that saw the hold).
var callFpKey = loadCallFpKey()

func loadCallFpKey() []byte {
	if k := getenv("XTROM_CALL_FP_KEY", ""); len(k) >= 32 {
		return []byte(k)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("call fingerprint key: " + err.Error())
	}
	return b
}

func callFP(action string, args map[string]Arg) string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	m := hmac.New(sha256.New, callFpKey)
	m.Write([]byte(action))
	for _, k := range keys {
		a := args[k]
		fmt.Fprintf(m, "\x00%s\x00%s\x00%t\x00%s\x00%s", k, a.Trust, a.Secret, a.Host, a.Value)
	}
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// sessionTag is a privacy-safe, stable id for an MCP session (the control plane accepts [A-Za-z0-9_-]{1,64}); the
// raw Mcp-Session-Id never leaves the gateway. It is the opaque tag a "session" approval is bound to; a keyless session has none (conversation.go), so
// no session approval is minted for it or covers it.
func sessionTag(sess string) string {
	if keyless(sess) {
		return ""
	}
	h := sha256.Sum256([]byte("xtrom-session\x00" + sess))
	return "mcp_" + hex.EncodeToString(h[:8])
}
