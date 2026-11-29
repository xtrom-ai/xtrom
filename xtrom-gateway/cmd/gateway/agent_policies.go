// A policy per agent (design/GATEWAY-FLEET.md §2).
//
// A gateway enforces its own agent's policy (XTROM_AGENT). An authenticated caller is another agent only when
// the gateway was told about it, through a caller token (XTROM_INBOUND_TOKENS) or an identity-provider link in
// the signed directive, and it is then decided under ITS policy and ITS approvals, never the gateway agent's.
// Each such agent gets its own policy and allowance cache, created on its first call, kept fresh in the
// background while it is active and dropped after an idle hour. Until its signed policy is fetched and
// verified, that agent's calls fail closed; other agents are unaffected.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sync"
	"time"
)

// agentScope is everything a decision reads that belongs to one agent.
type agentScope struct {
	agent         string
	policyGet     func() (caps, allow map[string]bool, env, version string, ok bool)
	policyOffline func() bool
	sensGet       func() map[string]int
	tuneGet       func() tuning
	plannersGet   func() ([]string, bool)
	allowances    *AllowanceCache
}

// scopeOf binds a policy cache (and an allowance cache, nil for none) to the closures decisions read.
func scopeOf(agent string, pc *PolicyCache, ac *AllowanceCache) agentScope {
	return agentScope{
		agent: agent,
		policyGet: func() (caps, allow map[string]bool, env, version string, ok bool) {
			c, a, e, v, ok := pc.GetBundle()
			if ok && !pc.Fresh() {
				pc.KickRefresh() // single-flight, spaced; the hot path never blocks
			}
			return c, a, e, v, ok
		},
		policyOffline: func() bool {
			s, _ := pc.PolicyState() // "expired" never decides: those calls fail closed
			return s == "offline"
		},
		sensGet:     pc.Sensitivity,
		tuneGet:     pc.Tuning,
		plannersGet: pc.Planners,
		allowances:  ac,
	}
}

const (
	agentPolicyIdle      = time.Hour
	agentPolicyRetry     = 5 * time.Second // after a failed first fetch, don't ask again for every call
	defaultMaxAgentCache = 256
)

type agentEntry struct {
	scope    agentScope
	stop     chan struct{}
	lastUsed time.Time
}

// agentPolicies holds the caches of agents other than the gateway's own.
type agentPolicies struct {
	cpURL, tenant, auth, token string
	ttl, maxStale              time.Duration
	verifier                   policyVerifier
	cacheDir                   string // "" → not kept across restarts
	max                        int
	now                        func() time.Time
	// newPolicy and newAllowances build an agent's caches (the constructors fetch synchronously); tests swap them.
	newPolicy     func(agent, cacheFile string) (*PolicyCache, error)
	newAllowances func(agent string) *AllowanceCache

	mu      sync.Mutex
	entries map[string]*agentEntry
	failed  map[string]time.Time
}

func newAgentPolicies(cpURL, tenant, token string, ttl, maxStale time.Duration, v policyVerifier,
	cacheDir string, max int) *agentPolicies {
	if max <= 0 {
		max = defaultMaxAgentCache
	}
	a := &agentPolicies{cpURL: cpURL, tenant: tenant, auth: "Bearer " + token, token: token, ttl: ttl,
		maxStale: maxStale, verifier: v, cacheDir: cacheDir, max: max, now: time.Now,
		entries: map[string]*agentEntry{}, failed: map[string]time.Time{}}
	a.newPolicy = func(agent, cacheFile string) (*PolicyCache, error) {
		return NewPersistentPolicyCache(a.cpURL, a.tenant, agent, a.auth, a.ttl, a.maxStale, a.verifier, cacheFile)
	}
	a.newAllowances = func(agent string) *AllowanceCache {
		ac := NewAllowanceCache(a.cpURL, a.tenant, agent, a.token, a.ttl, a.maxStale, a.verifier)
		_ = ac.Refresh() // holds stay holds until it succeeds
		return ac
	}
	return a
}

// cacheFile is where an agent's last verified bundle is kept: named by a hash, never by the agent string.
func (a *agentPolicies) cacheFile(agent string) string {
	if a.cacheDir == "" {
		return ""
	}
	h := sha256.Sum256([]byte(agent))
	return filepath.Join(a.cacheDir, hex.EncodeToString(h[:8])+".json")
}

// scope returns the agent's scope, creating its caches on first use. ok=false: no verified policy for the agent
// yet (its calls fail closed).
func (a *agentPolicies) scope(agent string) (agentScope, bool) {
	now := a.now()
	a.mu.Lock()
	a.sweepLocked(now)
	if e, ok := a.entries[agent]; ok {
		e.lastUsed = now
		a.mu.Unlock()
		return e.scope, true
	}
	if at, ok := a.failed[agent]; ok && now.Sub(at) < agentPolicyRetry {
		a.mu.Unlock()
		return agentScope{}, false
	}
	if len(a.entries) >= a.max {
		a.evictOldestLocked()
	}
	a.mu.Unlock()

	// Fetched outside the lock: one slow agent never stalls the others. Two first calls for the same agent may
	// both fetch; the second result is discarded.
	pc, err := a.newPolicy(agent, a.cacheFile(agent))
	if err != nil {
		a.mu.Lock()
		a.failed[agent] = now
		a.mu.Unlock()
		return agentScope{}, false
	}
	ac := a.newAllowances(agent)
	e := &agentEntry{scope: scopeOf(agent, pc, ac), stop: make(chan struct{}), lastUsed: now}

	a.mu.Lock()
	defer a.mu.Unlock()
	if cur, ok := a.entries[agent]; ok {
		return cur.scope, true
	}
	delete(a.failed, agent)
	a.entries[agent] = e
	pc.StartBackgroundRefresh(e.stop)
	if ac != nil {
		ac.StartBackgroundRefresh(e.stop)
	}
	return e.scope, true
}

func (a *agentPolicies) sweepLocked(now time.Time) {
	for k, e := range a.entries {
		if now.Sub(e.lastUsed) > agentPolicyIdle {
			close(e.stop)
			delete(a.entries, k)
		}
	}
	for k, at := range a.failed {
		if now.Sub(at) > agentPolicyRetry {
			delete(a.failed, k)
		}
	}
}

func (a *agentPolicies) evictOldestLocked() {
	var oldK string
	var old time.Time
	for k, e := range a.entries {
		if oldK == "" || e.lastUsed.Before(old) {
			oldK, old = k, e.lastUsed
		}
	}
	if oldK != "" {
		close(a.entries[oldK].stop)
		delete(a.entries, oldK)
	}
}

func (a *agentPolicies) len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}
