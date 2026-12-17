// Policy cache invalidation + version tag.
//
// The gateway used to load `caps` / `allow` from environment variables once at
// boot and never look at the control plane again. That meant a customer changing
// their policy in the console had NO way to reach the data plane until the
// gateway restarted — days, not seconds. Silent stale enforcement is the exact
// failure mode a paying customer will not forgive.
//
// PolicyCache fixes that:
//   - Polls GET /v1/gateway/policy?agent= on a TTL (default 30s) and rebuilds
//     the capability set from the returned bundle.
//   - Stamps every Decision with the policy revision ("policy_version") that
//     produced it — so post-hoc audit + SIEM can prove which policy applied to
//     which action, without joining against a separate table.
//   - If the control plane is unreachable and the cached entry ages past
//     `maxStale`, the cache returns ok=false and the gateway fails CLOSED
//     (denies with fail_closed reason_code). Better to be inconvenient than
//     wrong — a firewall's job is to be safe, not agreeable.
//   - Except for a VERIFIED signed bundle (design/OUTAGE-RESILIENCE.md): it stays in force for the
//     window the workspace signed into it (max_offline_seconds), counted from the last successful
//     refresh, then fails closed. Nothing about a signed bundle got less trustworthy because Xtrom is
//     unreachable; an outage of ours must not stop every agent. With a cache file, the last verified
//     bundle also survives a restart (re-verified on load). Unsigned bundles keep the maxStale limit.
//
// Standalone: without XTROM_CONTROL_PLANE_URL the gateway enforces the env-based `caps` (local runs
// and tests) and stamps PolicyVersion="".
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PolicyCache holds a single-agent view of the current entitlement policy. In
// production one gateway is usually pinned to one (tenant, agent) pair — the
// deployment story (sidecar next to the agent) makes multi-agent sharing rare.
// If that changes, the internal map is trivially extendable.
type PolicyCache struct {
	tenant          string
	agent           string
	controlPlaneURL string
	ttl             time.Duration
	maxStale        time.Duration
	httpClient      *http.Client
	authHeader      string // "Bearer <enrollment token>"
	etag            string // of the response in force: sent as If-None-Match, a 304 means unchanged

	mu             sync.RWMutex
	caps           map[string]bool
	allow          map[string]bool
	env            string
	version        string
	sens           map[string]int // per-policy sensitivity overrides (0=LOW..2=HIGH)
	planners       []string       // identities that may register plans for this agent (plans.go)
	tun            tuning         // balanced mode + known destinations (zero = strict)
	signedAt       int64          // signed_at of the bundle in force (rollback guard)
	verifier       policyVerifier // nil only with XTROM_LOCAL_DEV=1 (unsigned accepted); otherwise strict
	maxOffline     time.Duration  // signed offline window of the verified bundle in force (0 = maxStale only)
	cacheFile      string         // where the last verified bundle is kept for a restart ("" = not kept)
	lastRefreshOK  time.Time
	lastRefreshErr error

	// Hot-path refresh kicks are single-flight and spaced out: when the control plane is slow or
	// down, N requests/s must not become N refresh goroutines/s hammering it from every gateway.
	refreshing atomic.Bool
	lastKickNs atomic.Int64
}

// minKickGap spaces hot-path refresh attempts while the cache is stale.
var minKickGap = 2 * time.Second // var for tests

// KickRefresh starts a background refresh unless one is running or one started < minKickGap ago.
// Never blocks. Returns whether a refresh was started.
func (c *PolicyCache) KickRefresh() bool {
	now := time.Now().UnixNano()
	if last := c.lastKickNs.Load(); now-last < int64(minKickGap) {
		return false
	}
	if !c.refreshing.CompareAndSwap(false, true) {
		return false
	}
	c.lastKickNs.Store(now)
	go func() {
		defer c.refreshing.Store(false)
		_ = c.Refresh()
	}()
	return true
}

// policyEnvelope is the shape returned by GET /v1/gateway/policy (and the console's GET /v1/policies/{agent}).
// We accept `version` as either an int or a string — the control-plane wraps
// its Policy dataclass and today emits an int; older tenants may have written
// a string. Normalising here keeps callers simple.
//
// `allowlist_hosts` and `env` now flow through so the gateway can drop
// its XTROM_ALLOW / XTROM_ENV env fallbacks once a bundle is loaded. Missing
// fields are tolerated (empty allow → egress with secret always denies;
// empty env → decide() treats as non-prod, i.e. no destructive step-up).
type policyEnvelope struct {
	Policy struct {
		Tenant         string          `json:"tenant"`
		Agent          string          `json:"agent"`
		Version        json.RawMessage `json:"version"`
		Capabilities   []string        `json:"capabilities"`
		AllowlistHosts []string        `json:"allowlist_hosts"`
		Env            string          `json:"env"`
		// Honoured only when no verifier is configured; a verifying cache reads the signed payload.
		SensitivityOverrides   map[string]string  `json:"sensitivity_overrides"`
		UntrustedContentStepup bool               `json:"untrusted_content_stepup"`
		KnownDestinations      []knownDest        `json:"known_destinations"`
		TransferThreshold      float64            `json:"transfer_stepup_threshold"`
		DestructiveActions     []string           `json:"destructive_actions"`
		FinancialActions       []string           `json:"financial_actions"`
		AmountArgs             []string           `json:"amount_args"`
		ThresholdCurrency      string             `json:"threshold_currency"`
		PIIEgress              map[string]string  `json:"pii_egress"`
		PromptDLP              map[string]string  `json:"prompt_dlp"`
		DLPDictionaries        []policyDictionary `json:"dlp_dictionaries"`
		UntrustedUserContent   string             `json:"untrusted_user_content"`
		Planners               []string           `json:"planners"`
		DirectoryTools         []string           `json:"directory_tools"`
		AllowlistedReads       bool               `json:"allowlisted_reads"`
		FetchActions           []string           `json:"fetch_actions"`
		SignedBundle           *signedBundle      `json:"signed_bundle"`
	} `json:"policy"`
}

// knownDest is one known destination in the policy RESPONSE, where the control plane keeps its type
// ({"type":"email","value":"…"}); a bare string is accepted too. (The signed payload carries plain values.)
type knownDest string

func (k *knownDest) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*k = knownDest(s)
		return nil
	}
	var o struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	*k = knownDest(o.Value)
	return nil
}

// NewPolicyCache builds a cache and performs a synchronous first refresh. If
// that refresh fails, the returned error propagates and the gateway MUST refuse
// to serve — starting up a fail-closed firewall with no policy is a footgun
// that we refuse to hand the operator.
func NewPolicyCache(controlPlaneURL, tenant, agent, authHeader string,
	ttl, maxStale time.Duration) (*PolicyCache, error) {
	return NewVerifiedPolicyCache(controlPlaneURL, tenant, agent, authHeader, ttl, maxStale, nil)
}

// NewVerifiedPolicyCache is NewPolicyCache with a signature verifier. A non-nil verifier makes the
// cache strict from the very first refresh: the gateway refuses to start on an unverifiable bundle.
func NewVerifiedPolicyCache(controlPlaneURL, tenant, agent, authHeader string,
	ttl, maxStale time.Duration, verifier policyVerifier) (*PolicyCache, error) {
	return NewPersistentPolicyCache(controlPlaneURL, tenant, agent, authHeader, ttl, maxStale, verifier, "")
}

// NewPersistentPolicyCache is NewVerifiedPolicyCache that keeps the last verified bundle in cacheFile. When
// the control plane can't be reached at start, the gateway starts on that bundle if its signature and its
// signed offline window still hold; otherwise it refuses to start, as before.
func NewPersistentPolicyCache(controlPlaneURL, tenant, agent, authHeader string,
	ttl, maxStale time.Duration, verifier policyVerifier, cacheFile string) (*PolicyCache, error) {
	if controlPlaneURL == "" || tenant == "" || agent == "" {
		return nil, errors.New("policy_cache: controlPlaneURL, tenant, agent all required")
	}
	c := &PolicyCache{
		tenant: tenant, agent: agent,
		controlPlaneURL: controlPlaneURL,
		ttl:             ttl, maxStale: maxStale,
		authHeader: authHeader,
		httpClient: newCPClient(3 * time.Second),
		verifier:   verifier,
		cacheFile:  cacheFile,
	}
	if err := c.Refresh(); err != nil {
		if cacheFile == "" || verifier == nil {
			return nil, err
		}
		if lerr := c.loadCacheFile(err); lerr != nil {
			return nil, errors.New(err.Error() + "; last-known-good policy not usable: " + lerr.Error())
		}
		log.Printf("WARN policy_cache: control plane unreachable at start (%v); enforcing last-known-good "+
			"signed policy v%s until %s", err, c.version, c.lastRefreshOK.Add(c.maxOffline).UTC().Format(time.RFC3339))
	}
	return c, nil
}

// expiredLocked: the cached policy may no longer be enforced. Fresh, or within maxStale of a failed refresh,
// or (verified bundles only) within the signed offline window since the last successful refresh → usable.
func (c *PolicyCache) expiredLocked() bool {
	if c.lastRefreshErr == nil {
		return false
	}
	age := time.Since(c.lastRefreshOK)
	if age <= c.maxStale {
		return false
	}
	return !(c.maxOffline > 0 && age < c.maxOffline)
}

// PolicyState is "" while the policy is fresh, "offline" while a verified bundle is enforced past maxStale
// within its signed window, and "expired" once that window has passed (every call then fails closed).
func (c *PolicyCache) PolicyState() (state string, offlineUntil time.Time) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastRefreshErr == nil || time.Since(c.lastRefreshOK) <= c.maxStale {
		return "", time.Time{}
	}
	until := c.lastRefreshOK.Add(c.maxOffline)
	if c.expiredLocked() {
		return "expired", until
	}
	return "offline", until
}

// Get returns the current capability set + version. `ok=false` means the cache
// is stale beyond maxStale AND the last refresh failed — the gateway MUST
// fail-closed (BLOCK with reason_code=fail_closed) instead of trusting a
// possibly-out-of-date policy. Never returns a nil map on ok=true.
func (c *PolicyCache) Get() (caps map[string]bool, version string, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.expiredLocked() {
		return nil, c.version, false
	}
	// Return a shallow copy so callers can't mutate the cache map.
	out := make(map[string]bool, len(c.caps))
	for k, v := range c.caps {
		out[k] = v
	}
	return out, c.version, true
}

// GetBundle returns caps + allowlist_hosts + env from the current cached
// bundle. Same fail-closed semantics as Get(). The gateway calls this
// on the hot path so a bundle change (new allow-listed host, tenant flipped
// out of prod) reaches enforcement within TTL — no restart required.
func (c *PolicyCache) GetBundle() (caps, allow map[string]bool, env, version string, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.expiredLocked() {
		return nil, nil, c.env, c.version, false
	}
	capOut := make(map[string]bool, len(c.caps))
	for k, v := range c.caps {
		capOut[k] = v
	}
	allowOut := make(map[string]bool, len(c.allow))
	for k, v := range c.allow {
		allowOut[k] = v
	}
	return capOut, allowOut, c.env, c.version, true
}

// Sensitivity returns a copy of the per-policy sensitivity overrides currently in force.
func (c *PolicyCache) Sensitivity() map[string]int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]int, len(c.sens))
	for k, v := range c.sens {
		out[k] = v
	}
	return out
}

// Tuning returns the balanced-mode / known-destinations settings in force (zero value = strict).
// Planners returns who may register plans for this agent, and whether a policy is loaded at all.
func (c *PolicyCache) Planners() ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.planners...), c.version != "" || len(c.caps) > 0
}

func (c *PolicyCache) Tuning() tuning {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tun // known is replaced wholesale on refresh, never mutated: safe to share
}

// Fresh reports whether the cached view is within TTL — i.e. no background
// refresh is needed. The hot decide() path uses this to decide whether to kick
// a refresh goroutine (never blocks on it).
func (c *PolicyCache) Fresh() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Since(c.lastRefreshOK) < c.ttl
}

// Refresh hits the control plane and updates the cached policy. Safe to call
// concurrently; the network call is done outside the write lock so it can't
// block Get() readers.
func (c *PolicyCache) Refresh() error {
	// The gateway's own route, on its enrollment token (design/GATEWAY-FLEET.md).
	u := strings.TrimRight(c.controlPlaneURL, "/") + "/v1/gateway/policy?agent=" + url.QueryEscape(c.agent)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		c.recordErr(err)
		return err
	}
	if c.authHeader != "" {
		req.Header.Set("Authorization", c.authHeader)
	}
	req.Header.Set("x-xtrom-api-version", apiVersion)
	req.Header.Set(bundleSchemaHeader, strconv.Itoa(bundleSchema))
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
		// Unchanged since the bundle in force: it is current as of now. (A re-signed bundle has a new ETag.)
		c.mu.Lock()
		c.lastRefreshOK, c.lastRefreshErr = time.Now(), nil
		c.mu.Unlock()
		return nil
	}
	if resp.StatusCode == http.StatusNotFound {
		// Explicit fail-closed signal from control plane: this (tenant, agent)
		// has no policy on file. Cache empty caps + empty version so Get() will
		// deny every action via L4:scope until an operator writes one.
		c.mu.Lock()
		c.caps = map[string]bool{}
		c.allow = map[string]bool{}
		c.env = ""
		c.version = ""
		c.sens = map[string]int{}
		c.tun = tuning{}
		c.maxOffline = 0
		c.lastRefreshOK = time.Now()
		c.lastRefreshErr = nil
		c.etag = ""
		c.mu.Unlock()
		// A removed policy must not come back from the kept copy after a restart: deny-all is stricter.
		if c.cacheFile != "" {
			_ = os.Remove(c.cacheFile)
		}
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		err := errors.New("policy_cache: control plane returned " + resp.Status)
		c.recordErr(err)
		return err
	}
	body, err := readCPBody(resp)
	if err != nil {
		c.recordErr(err)
		return err
	}
	now := time.Now()
	if err := c.apply(body, now); err != nil {
		c.recordErr(err)
		return err
	}
	c.keep(body, now)
	c.mu.Lock()
	c.etag = resp.Header.Get("ETag")
	c.mu.Unlock()
	if policyRefreshTotal != nil {
		if c := policyRefreshTotal["ok"]; c != nil {
			c.Inc()
		}
	}
	return nil
}

// apply parses a policy response, verifies it when a verifier is configured, and makes it the policy in force
// as of fetchedAt. On error nothing changes (the caller records it).
func (c *PolicyCache) apply(body []byte, fetchedAt time.Time) error {
	var env policyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return err
	}
	capList, hostList, envName := env.Policy.Capabilities, env.Policy.AllowlistHosts, env.Policy.Env
	version, overrides := normalizeVersion(env.Policy.Version), env.Policy.SensitivityOverrides
	stepup, known := env.Policy.UntrustedContentStepup, make([]string, 0, len(env.Policy.KnownDestinations))
	for _, k := range env.Policy.KnownDestinations {
		known = append(known, string(k))
	}
	threshold, extraDestructive, extraFinancial := env.Policy.TransferThreshold, env.Policy.DestructiveActions, env.Policy.FinancialActions
	amountArgs, thresholdCurrency := env.Policy.AmountArgs, env.Policy.ThresholdCurrency
	piiEgress := env.Policy.PIIEgress
	promptDLP, dictionaries, untrustedUser := env.Policy.PromptDLP, env.Policy.DLPDictionaries, env.Policy.UntrustedUserContent
	planners, directory := env.Policy.Planners, env.Policy.DirectoryTools
	reads, fetch := env.Policy.AllowlistedReads, env.Policy.FetchActions
	var signedAt int64
	var maxOffline time.Duration
	if c.verifier != nil {
		c.mu.RLock()
		minAt := c.signedAt
		c.mu.RUnlock()
		p, err := verifyBundle(c.verifier, env.Policy.SignedBundle, c.tenant, c.agent, minAt)
		if err != nil {
			if policyRefreshTotal != nil {
				if m := policyRefreshTotal["bad_signature"]; m != nil {
					m.Inc()
				}
			}
			return errors.New("policy_cache: rejected bundle: " + err.Error())
		}
		if s := p.MaxOfflineSeconds; s > 0 { // at most 7 days, whatever a payload says
			maxOffline = time.Duration(min(s, maxOfflineCap)) * time.Second
		}
		capList, hostList, envName = p.Capabilities, p.AllowlistHosts, p.Env
		version, overrides, signedAt = strconv.FormatInt(p.Version, 10), p.SensitivityOverrides, p.SignedAt
		stepup, known = p.UntrustedContentStepup, p.KnownDestinations
		threshold, extraDestructive, extraFinancial = p.TransferStepupThreshold, p.DestructiveActions, p.FinancialActions
		amountArgs, thresholdCurrency = p.AmountArgs, p.ThresholdCurrency
		piiEgress = p.PIIEgress
		promptDLP, dictionaries, untrustedUser = p.PromptDLP, p.DLPDictionaries, p.UntrustedUserContent
		planners, directory = p.Planners, p.DirectoryTools
		reads, fetch = p.AllowlistedReads, p.FetchActions
		if p.SchemaVersion < 3 {
			reads, fetch = false, nil // schema 2 never carries them
		}
	}
	if len(planners) > plannersMax {
		planners = planners[:plannersMax]
	}
	// A dictionary that doesn't validate refuses the whole bundle: the policy in force (or, once stale, a refusal)
	// rather than a prompt scan missing terms the customer listed.
	dicts, derr := compileDictionaries(dictionaries)
	if derr != nil {
		return errors.New("policy_cache: rejected bundle: " + derr.Error())
	}
	caps := make(map[string]bool, len(capList))
	for _, a := range capList {
		if a != "" {
			caps[a] = true
		}
	}
	allow := make(map[string]bool, len(hostList))
	for _, h := range hostList {
		if h != "" {
			allow[h] = true
		}
	}
	c.mu.Lock()
	c.caps = caps
	c.allow = allow
	c.env = envName
	c.version = version
	c.sens = sensLevels(overrides)
	c.tun = tuning{contentStepup: stepup, known: make(map[string]bool, len(known)), transferThreshold: threshold,
		destructive: make(map[string]bool, len(extraDestructive)), financial: make(map[string]bool, len(extraFinancial))}
	for _, a := range extraDestructive {
		if a != "" {
			c.tun.destructive[a] = true
		}
	}
	for _, a := range extraFinancial {
		if a != "" {
			c.tun.financial[a] = true
		}
	}
	c.tun.amountArgs = make(map[string]bool, len(amountArgs))
	for _, a := range amountArgs {
		if a != "" {
			c.tun.amountArgs[strings.ToLower(a)] = true
		}
	}
	c.tun.thresholdCurrency = thresholdCurrency
	// Only the three classes the rule reads, so the map is bounded and the same whatever the payload's key order.
	c.tun.piiEgress = make(map[string]string, 3)
	for _, k := range []string{"card", "emails", "ssn"} {
		if v, ok := piiEgress[k]; ok {
			c.tun.piiEgress[k] = v
		}
	}
	c.tun.dlp = dlpPolicy{classes: make(map[string]string, len(dlpClasses)), dicts: dicts}
	for _, k := range dlpClasses { // only the built-in classes; an unknown action blocks (fail closed)
		if v, ok := promptDLP[k]; ok {
			if _, known := dlpActions[v]; !known {
				v = "block"
			}
			c.tun.dlp.classes[k] = v
		}
	}
	c.tun.untrustedUser = normalizeUntrustedUser(untrustedUser)
	for _, d := range known {
		if d != "" {
			c.tun.known[d] = true
		}
	}
	c.tun.directory = make(map[string]bool, len(directory))
	for _, d := range directory {
		if d != "" {
			c.tun.directory[d] = true
		}
	}
	c.planners = append([]string(nil), planners...)
	c.tun.allowlistedReads = reads
	c.tun.fetch = make(map[string]bool, len(fetch))
	for _, a := range fetch {
		if a != "" {
			c.tun.fetch[a] = true
		}
	}
	if signedAt > c.signedAt {
		c.signedAt = signedAt
	}
	c.maxOffline = maxOffline
	c.lastRefreshOK = fetchedAt
	c.lastRefreshErr = nil
	c.mu.Unlock()
	return nil
}

// maxOfflineCap is the longest offline window a gateway honours (7 days), whatever a payload says.
const maxOfflineCap = 7 * 24 * 3600

// keptPolicy is the cache file: the last verified policy response and when it was fetched.
type keptPolicy struct {
	FetchedAt int64           `json:"fetched_at"`
	Body      json.RawMessage `json:"body"`
}

// keep writes the last verified response to the cache file (owner-only, atomic rename). Signed bundles only:
// an unverified policy is never kept. A write failure is logged, never fatal: it only loses restart survival.
func (c *PolicyCache) keep(body []byte, fetchedAt time.Time) {
	if c.cacheFile == "" || c.verifier == nil {
		return
	}
	b, err := json.Marshal(keptPolicy{FetchedAt: fetchedAt.Unix(), Body: body})
	if err == nil {
		err = writeFileAtomic(c.cacheFile, b)
	}
	if err != nil {
		log.Printf("policy_cache: could not keep the last verified policy in %s: %v", c.cacheFile, err)
	}
}

// loadCacheFile starts the cache from the kept bundle: re-verified (signature, tenant, agent) and only within
// its signed offline window since it was fetched. bootErr is why the control plane couldn't be used.
func (c *PolicyCache) loadCacheFile(bootErr error) error {
	f, err := os.Open(c.cacheFile)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := readBounded(f, cpMaxBody+4096)
	if err != nil {
		return err
	}
	var kept keptPolicy
	if err := json.Unmarshal(b, &kept); err != nil {
		return errors.New("cache file is not a kept policy")
	}
	fetched := time.Unix(kept.FetchedAt, 0)
	if kept.FetchedAt <= 0 || fetched.After(time.Now().Add(time.Minute)) {
		return errors.New("cache file has an invalid fetch time")
	}
	if err := c.apply(kept.Body, fetched); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The fetch time is the file's own claim, not signed. The window counts from no later than the bundle's
	// signature: Xtrom re-signs bundles within a quarter of their window, so an old, looser bundle written back
	// into the file with a fresh fetch time is still past its window.
	if signed := time.Unix(c.signedAt, 0); c.signedAt > 0 && signed.Before(fetched) {
		fetched = signed
		c.lastRefreshOK = fetched
	}
	c.lastRefreshErr = bootErr
	if c.maxOffline <= 0 || time.Since(fetched) >= c.maxOffline {
		return errors.New("kept policy is past its signed offline window") // the caller refuses to start
	}
	return nil
}

// readBounded reads at most n bytes; a larger input is an error, never a truncated parse.
func readBounded(r io.Reader, n int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > n {
		return nil, errors.New("cache file too large")
	}
	return b, nil
}

// normalizeVersion accepts an int or a string version and returns a string.
// The control plane's Policy dataclass stores an int today; some older data
// paths may emit a string. Both are legal cache-invalidation keys.
func normalizeVersion(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n float64
	if json.Unmarshal(raw, &n) == nil {
		return strconv.FormatInt(int64(n), 10)
	}
	return string(raw)
}

func (c *PolicyCache) recordErr(err error) {
	c.mu.Lock()
	c.lastRefreshErr = err
	c.mu.Unlock()
	if policyRefreshTotal != nil {
		if c := policyRefreshTotal["err"]; c != nil {
			c.Inc()
		}
	}
}

// StartBackgroundRefresh kicks off a goroutine that refreshes on a TTL cadence.
// Cheap on the hot path — the /v1/authorize handler never blocks on the
// control plane. The stop channel lets tests shut the refresher down cleanly.
func (c *PolicyCache) StartBackgroundRefresh(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(c.ttl)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = c.Refresh() // errors are recorded on the cache; Get()'s ok=false handles them
			}
		}
	}()
}

// writeFileAtomic writes b to path owner-only (0600) via a temp file and rename, so a reader never sees a
// partial file.
func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".xtrom-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
