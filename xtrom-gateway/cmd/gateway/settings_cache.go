// Tenant settings cache (gateway side of the global kill-switch).
//
// The kill-switch is the single scariest control in the product: one boolean
// that turns off L3/L4 enforcement for a whole tenant. It exists for exactly
// one scenario — an active incident where the *product* itself has become the
// customer's problem (e.g. a bad policy rollout is blocking legitimate work
// during a live outage). In that moment the CISO needs a switch, not a
// support ticket.
//
// The control plane owns the audited toggle: admin role required, human
// reason required, before/after captured in the audit trail (the
// control plane's "settings.kill_switch" setting).
//
// The gateway's job is to observe the setting quickly and honor it. This
// cache polls GET /v1/gateway/directive on a short TTL (default 30s — same cadence as
// PolicyCache); when `enforcement_enabled=false`, the /v1/authorize handler
// short-circuits to ALLOW with layer=L0:enforcement-disabled and reason_code
// enforcement.disabled, but STILL writes the audit event so the CISO can see
// exactly what would have been blocked while the switch was flipped.
//
// Signed directive: with a policy verifier (every gateway that takes policy from a control plane), the kill
// switch and monitor mode are taken ONLY from the signed directive the response carries (control plane:
// app/directive.py), verified with the policy key, for this tenant, never older than the last one accepted.
// No directive, or one that fails any check, means enforce: a response edited in transit can't switch a
// gateway off. Without a verifier (XTROM_LOCAL_DEV) the plain fields are used.
//
// Fail-safe posture: if the control plane is unreachable and the cached
// setting is missing/stale beyond maxStale, or "off" arrives without a valid
// expiry, the cache reports Enabled()=true (fail SAFE — keep enforcing). This is the opposite of PolicyCache's
// fail-closed BLOCK, and deliberately so: a kill-switch that can be flipped
// on by a network partition is not a kill-switch.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type SettingsCache struct {
	tenant          string
	controlPlaneURL string
	ttl             time.Duration
	maxStale        time.Duration
	httpClient      *http.Client
	authHeader      string         // "Bearer <enrollment token>"
	etag            string         // of the response in force: sent as If-None-Match
	verifier        policyVerifier // nil only in local dev
	minSignedAt     int64          // rollback guard: the newest directive accepted
	// Agent sign-in from the verified directive: the issuers last accepted, and who to tell when they change.
	signin     []*idpIssuer
	held       map[string]heldAgent // agent → its hold, from the last accepted directive
	stopAll    bool                 // every agent is stopped, from the last accepted directive
	signinSeen bool
	onSignin   func([]*idpIssuer)
	signinFile string // the last verified directive, so sign-in survives a restart during an outage

	mu             sync.RWMutex
	enforcement    bool
	expiresAt      *time.Time
	killReason     string
	expiredLogged  bool
	lastRefreshOK  time.Time
	lastRefreshErr error
	// Workspace mode (docs/design/WORKSPACE-MODE.md): monitor only while fresh and unexpired.
	monitor        bool
	monitorExpires *time.Time
}

type settingsEnvelope struct {
	Settings struct {
		EnforcementEnabled       *bool  `json:"enforcement_enabled"`
		ExpiresAt                string `json:"expires_at"`
		EnforcementKillExpiresAt string `json:"enforcement_kill_expires_at"`
		EnforcementKillReason    string `json:"enforcement_kill_reason"`
	} `json:"settings"`
	WorkspaceMode *struct {
		Mode      string `json:"mode"`
		ExpiresAt string `json:"expires_at"`
	} `json:"workspace_mode"`
	Directive *signedBundle `json:"directive"`
}

const directiveSchema = "xtrom.directive/1"

// directivePayload is the signed content (control plane: app/directive.py).
type directivePayload struct {
	Schema                   string  `json:"schema"`
	Tenant                   string  `json:"tenant"`
	EnforcementEnabled       bool    `json:"enforcement_enabled"`
	EnforcementKillExpiresAt *string `json:"enforcement_kill_expires_at"`
	WorkspaceMode            struct {
		Mode      string  `json:"mode"`
		ExpiresAt *string `json:"expires_at"`
	} `json:"workspace_mode"`
	SignedAt int64 `json:"signed_at"`
	// AgentSignin: identity providers agents may sign in with, their client→agent links and signing keys
	// (design/IDP-AGENT-IDENTITY.md). Present only when the workspace configured it.
	AgentSignin []signinIssuer `json:"agent_signin"`
	// HeldAgents: agents every call of which is refused (block, a quarantine) or held for a person (hold, a SOC
	// step-up, until its end). Present only when there are any (design/CONTAINMENT-ENFORCEMENT.md).
	HeldAgents []heldAgent `json:"held_agents"`
	// StopAll: every agent in the workspace is stopped, named above or not (docs/design/STOP-ALL-AGENTS.md).
	// Present only while it is on.
	StopAll bool `json:"stop_all"`
}

type heldAgent struct {
	Agent string `json:"agent"`
	Mode  string `json:"mode"` // block | hold
	Until int64  `json:"until,omitempty"`
}

type signinIssuer struct {
	Issuer   string            `json:"issuer"`
	Audience string            `json:"audience"`
	Claims   []string          `json:"claims"`
	Agents   map[string]string `json:"agents"`
	Keys     []json.RawMessage `json:"keys"`
}

// issuers converts a verified directive's sign-in section; an issuer whose keys don't parse is skipped.
func signinIssuers(list []signinIssuer) []*idpIssuer {
	out := make([]*idpIssuer, 0, len(list))
	for _, s := range list {
		raw, _ := json.Marshal(map[string]any{"keys": s.Keys})
		keys, err := parseJWKS(raw)
		if err != nil || s.Issuer == "" || s.Audience == "" || len(s.Agents) == 0 {
			continue
		}
		claims := s.Claims
		if len(claims) == 0 {
			claims = defaultClaims
		}
		out = append(out, &idpIssuer{Issuer: s.Issuer, Audience: s.Audience, Claims: claims, Agents: s.Agents, keys: keys})
	}
	return out
}

// verifyDirective checks the envelope, then the schema, the tenant and the rollback guard.
func verifyDirective(v policyVerifier, sb *signedBundle, tenant string, minSignedAt int64) (*directivePayload, error) {
	raw, err := verifyEnvelope(v, sb)
	if err != nil {
		return nil, err
	}
	var p directivePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("directive payload: %w", err)
	}
	if p.Schema != directiveSchema { // a signed policy or allowance payload can't be replayed as a directive
		return nil, fmt.Errorf("unsupported directive schema %q", p.Schema)
	}
	if p.Tenant != tenant {
		return nil, fmt.Errorf("directive is for %s, not %s", p.Tenant, tenant)
	}
	if p.SignedAt < minSignedAt {
		return nil, fmt.Errorf("directive is older than the one in force (%d < %d)", p.SignedAt, minSignedAt)
	}
	return &p, nil
}

// NewSettingsCache builds a cache and performs one synchronous refresh. If
// the first refresh fails the caller may still proceed (fail-safe posture):
// the cache defaults to enforcement=true, so an unreachable control plane at
// boot means "keep enforcing" — not "silently allow everything".
func NewSettingsCache(controlPlaneURL, tenant, authHeader string,
	ttl, maxStale time.Duration, verifier policyVerifier) (*SettingsCache, error) {
	if controlPlaneURL == "" || tenant == "" {
		return nil, errors.New("settings_cache: controlPlaneURL and tenant required")
	}
	c := &SettingsCache{
		tenant:          tenant,
		controlPlaneURL: controlPlaneURL,
		ttl:             ttl, maxStale: maxStale,
		authHeader:  authHeader,
		verifier:    verifier,
		enforcement: true, // safe default before first refresh
		httpClient:  newCPClient(3 * time.Second),
	}
	_ = c.Refresh() // best-effort; error tracked on the cache
	return c, nil
}

// Enabled returns the current effective value of enforcement_enabled. When
// the cache is stale beyond maxStale AND the last refresh failed, Enabled()
// returns true (fail-SAFE — keep enforcing).
func (c *SettingsCache) Enabled() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopAll { // "stop every agent" outranks "let every call through"
		return true
	}
	if time.Since(c.lastRefreshOK) > c.maxStale && c.lastRefreshErr != nil {
		return true
	}
	// Like monitor, the kill switch always ends: "off" without a parseable expiry (the control plane always
	// sets one, at most 24h out) is not honoured.
	if !c.enforcement && c.expiresAt == nil {
		return true
	}
	if !c.enforcement && time.Now().After(*c.expiresAt) {
		if !c.expiredLogged {
			c.expiredLogged = true
			if c.killReason != "" {
				log.Printf("kill-switch expired at %s; treating enforcement_enabled=false as expired and re-enabling enforcement (reason=%q)", c.expiresAt.UTC().Format(time.RFC3339), c.killReason)
			} else {
				log.Printf("kill-switch expired at %s; treating enforcement_enabled=false as expired and re-enabling enforcement", c.expiresAt.UTC().Format(time.RFC3339))
			}
			if killSwitchExpired != nil {
				killSwitchExpired.Inc()
			}
		}
		return true
	}
	return c.enforcement
}

// Monitor reports whether the workspace has every agent in monitor right now: the last refresh said so,
// it is within maxStale, and the expiry has not passed. A stale or failed refresh never loosens.
func (c *SettingsCache) Monitor() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.stopAll || !c.monitor || c.monitorExpires == nil || !time.Now().Before(*c.monitorExpires) {
		return false
	}
	return time.Since(c.lastRefreshOK) <= c.maxStale
}

func (c *SettingsCache) Fresh() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Since(c.lastRefreshOK) < c.ttl
}

func (c *SettingsCache) Refresh() error {
	// The gateway's own route, on its enrollment token (design/GATEWAY-FLEET.md).
	u := strings.TrimRight(c.controlPlaneURL, "/") + "/v1/gateway/directive"
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		c.recordErr(err)
		return err
	}
	if c.authHeader != "" {
		req.Header.Set("Authorization", c.authHeader)
	}
	req.Header.Set("x-xtrom-api-version", apiVersion)
	c.mu.RLock()
	etag := c.etag
	c.mu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.recordErr(err)
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		c.mu.Lock()
		c.lastRefreshOK, c.lastRefreshErr = time.Now(), nil
		c.mu.Unlock()
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		e := errors.New("settings_cache: control plane returned " + resp.Status)
		c.recordErr(e)
		return e
	}
	body, err := readCPBody(resp)
	if err != nil {
		c.recordErr(err)
		return err
	}
	var env settingsEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		c.recordErr(err)
		return err
	}
	var enforcementEnabled *bool
	killExpires, killReason := env.Settings.ExpiresAt, env.Settings.EnforcementKillReason
	if killExpires == "" {
		killExpires = env.Settings.EnforcementKillExpiresAt
	}
	wmMode, wmExpires := "", ""
	if wm := env.WorkspaceMode; wm != nil {
		wmMode, wmExpires = wm.Mode, wm.ExpiresAt
	}
	signedAt := int64(0)
	if c.verifier != nil {
		// Only the signed directive may loosen: without a valid one, enforce and no monitor.
		f := true
		enforcementEnabled, killExpires, wmMode, wmExpires = &f, "", "", ""
		c.mu.RLock()
		minAt := c.minSignedAt
		c.mu.RUnlock()
		if env.Directive != nil {
			d, derr := verifyDirective(c.verifier, env.Directive, c.tenant, minAt)
			if derr != nil {
				log.Printf("settings_cache: directive rejected, enforcing: %v", derr)
			} else {
				c.acceptSignin(d.AgentSignin)
				c.acceptHeld(d.HeldAgents, d.StopAll)
				c.keepDirective(env.Directive)
				e := d.EnforcementEnabled
				enforcementEnabled, signedAt = &e, d.SignedAt
				if d.EnforcementKillExpiresAt != nil {
					killExpires = *d.EnforcementKillExpiresAt
				}
				wmMode = d.WorkspaceMode.Mode
				if d.WorkspaceMode.ExpiresAt != nil {
					wmExpires = *d.WorkspaceMode.ExpiresAt
				}
			}
		}
	} else {
		enforcementEnabled = env.Settings.EnforcementEnabled
		if env.Directive != nil { // local runs without a key: the directive's content, unverified (tighten-only)
			if raw, err := base64.StdEncoding.DecodeString(env.Directive.Payload); err == nil {
				var d directivePayload
				if json.Unmarshal(raw, &d) == nil {
					c.acceptHeld(d.HeldAgents, d.StopAll)
				}
			}
		}
	}
	enforce := true // if the field is absent, default to enforcing (fail-safe)
	if enforcementEnabled != nil {
		enforce = *enforcementEnabled
	}
	var expires *time.Time
	if killExpires != "" {
		if t, err := time.Parse(time.RFC3339, killExpires); err == nil {
			tt := t.UTC()
			expires = &tt
		}
	}
	// Monitor needs an explicit, parseable, future expiry; anything else is enforce.
	monitor, monitorExp := false, (*time.Time)(nil)
	if wmMode == "monitor" {
		if t, err := time.Parse(time.RFC3339, wmExpires); err == nil && time.Now().Before(t) {
			tt := t.UTC()
			monitor, monitorExp = true, &tt
		}
	}
	c.mu.Lock()
	c.monitor, c.monitorExpires = monitor, monitorExp
	c.enforcement = enforce
	c.expiresAt = expires
	c.killReason = killReason
	if signedAt > c.minSignedAt {
		c.minSignedAt = signedAt
	}
	c.expiredLogged = false
	c.lastRefreshOK = time.Now()
	c.lastRefreshErr = nil
	c.etag = resp.Header.Get("ETag")
	c.mu.Unlock()
	return nil
}

func (c *SettingsCache) recordErr(err error) {
	c.mu.Lock()
	c.lastRefreshErr = err
	c.mu.Unlock()
}

func (c *SettingsCache) StartBackgroundRefresh(stop <-chan struct{}) {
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

// acceptSignin records a verified directive's sign-in issuers and passes them on. Never from an unverified
// response: who may act as which agent is decided only by a signed directive.
func (c *SettingsCache) acceptSignin(list []signinIssuer) {
	issuers := signinIssuers(list)
	c.mu.Lock()
	c.signin, c.signinSeen = issuers, true
	hook := c.onSignin
	c.mu.Unlock()
	if hook != nil {
		hook(issuers)
	}
}

// SetSigninHook wires agent sign-in to caller authentication and hands it the issuers already accepted.
func (c *SettingsCache) SetSigninHook(fn func([]*idpIssuer)) {
	c.mu.Lock()
	c.onSignin = fn
	issuers, seen := c.signin, c.signinSeen
	c.mu.Unlock()
	if seen {
		fn(issuers)
	}
}

// keptDirective is the last verified directive and when it was fetched.
type keptDirective struct {
	FetchedAt int64         `json:"fetched_at"`
	Directive *signedBundle `json:"directive"`
}

// keepDirective writes the last verified directive (owner-only, atomic). Errors only cost restart survival.
func (c *SettingsCache) keepDirective(sb *signedBundle) {
	if c.signinFile == "" || sb == nil {
		return
	}
	b, err := json.Marshal(keptDirective{FetchedAt: time.Now().Unix(), Directive: sb})
	if err == nil {
		err = writeFileAtomic(c.signinFile, b)
	}
	if err != nil {
		log.Printf("settings_cache: could not keep the last verified directive: %v", err)
	}
}

// loadSigninFile restores agent sign-in (and only sign-in: never the kill switch or monitor mode) from the
// kept directive after a restart, re-verified, if it was fetched within the last 7 days.
func (c *SettingsCache) loadSigninFile() error {
	b, err := os.ReadFile(c.signinFile)
	if err != nil {
		return err
	}
	var kept keptDirective
	if err := json.Unmarshal(b, &kept); err != nil || kept.Directive == nil {
		return errors.New("not a kept directive")
	}
	age := time.Since(time.Unix(kept.FetchedAt, 0))
	if kept.FetchedAt <= 0 || age < -time.Minute || age > maxOfflineCap*time.Second {
		return errors.New("kept directive is too old")
	}
	d, err := verifyDirective(c.verifier, kept.Directive, c.tenant, 0)
	if err != nil {
		return err
	}
	// Counted from the signature too (the fetch time isn't signed): Xtrom re-signs directives hourly, so a
	// replayed old one (that still linked a since-removed client, say) is refused.
	if since := time.Since(time.Unix(d.SignedAt, 0)); d.SignedAt <= 0 || since > maxOfflineCap*time.Second {
		return errors.New("kept directive was signed too long ago")
	}
	c.acceptSignin(d.AgentSignin)
	c.acceptHeld(d.HeldAgents, d.StopAll) // a quarantine or a stop survives a restart during an outage
	c.mu.Lock()
	if d.SignedAt > c.minSignedAt { // and an older directive can't be replayed to release it
		c.minSignedAt = d.SignedAt
	}
	c.mu.Unlock()
	return nil
}

// acceptHeld replaces the held agents with those of a directive just accepted (verified and not older than the
// last one: the rollback guard), so only a newer signed directive can release an agent, or every agent.
func (c *SettingsCache) acceptHeld(list []heldAgent, stopAll bool) {
	m := make(map[string]heldAgent, len(list))
	for _, h := range list {
		if h.Agent != "" && (h.Mode == "block" || h.Mode == "hold") {
			m[h.Agent] = h
		}
	}
	c.mu.Lock()
	if stopAll != c.stopAll {
		if stopAll {
			log.Printf("STOP ALL AGENTS: the workspace stopped every agent; every call is refused until it is released")
		} else {
			log.Printf("stop all agents released: agents run under their policy again")
		}
	}
	c.held, c.stopAll = m, stopAll
	c.mu.Unlock()
}

// Stopped reports whether the workspace stopped every agent. Unlike the bypass and monitor it never goes stale: only a
// newer signed directive releases it, so losing the control plane keeps agents stopped.
func (c *SettingsCache) Stopped() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stopAll
}

// Held is how an agent is held: "stopped" (every agent is), "block" (its every call refused), "hold" (its every call
// waits for a person) or "".
func (c *SettingsCache) Held(agent string) string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	h, ok := c.held[agent]
	stopped := c.stopAll
	c.mu.RUnlock()
	switch {
	case stopped: // whoever the caller is, named or not
		return heldStopped
	case agent == "":
		return ""
	case !ok:
		return ""
	case h.Mode == "hold" && h.Until > 0 && time.Now().Unix() >= h.Until:
		return ""
	}
	return h.Mode
}
