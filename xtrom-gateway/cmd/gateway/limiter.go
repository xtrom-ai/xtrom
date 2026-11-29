// Token-bucket rate limiting on the enforcement hot path.
//
// Why this control exists: a mis-configured agent in a `while True: call_tool()`
// loop can pin an /v1/authorize gateway at 10k+ req/s. That's not enforcement —
// that's a self-inflicted DoS + a massive audit-noise event. Worse, a *compromised*
// agent can use rate to hide malicious calls in a flood. We cap both:
//
//   - Per-identity — 100 rps default. A single agent should not be doing more.
//   - Per-tenant — 1000 rps default. Bounds noisy-neighbour blast radius when
//     one tenant is running 20 agents against a shared gateway.
//
// The buckets are in-process — a single-agent sidecar deployment is the common
// shape; horizontally-sharded gateways would swap this for a Redis-backed
// counter without changing the `Allow(key)` contract.
//
// Rejection returns HTTP 429 with a `Retry-After` seconds header the SDK can
// respect. We audit the reject at the LogSink layer so the customer sees "you
// hit the limit" in the same place they see enforcement events — nothing
// silently drops.
package main

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a two-tier token-bucket: one bucket per identity + one per tenant.
// Both must pass for a request to be admitted (the tighter limit wins). Bucket
// size = 2 * rate so short bursts (double the sustained rate for one second)
// pass through; sustained excess hits the wall.
type Limiter struct {
	perIdentityRPS float64
	perTenantRPS   float64
	mu             sync.Mutex
	identity       map[string]*bucket
	tenant         map[string]*bucket
	now            func() time.Time // injectable for tests
	lastSweep      time.Time
	// shared: the fleet's buckets in the session store, so the configured rate is the rate across all replicas
	// (design/GATEWAY-FLEET.md §3). When the store fails, fallback (this task's share: rate / replicas) decides.
	shared   *sharedState
	fallback *Limiter
}

// withShared makes l's buckets fleet-wide; replicas is how many tasks share the rate when the store is down.
func (l *Limiter) withShared(st *sharedState, replicas int) *Limiter {
	if l == nil || st == nil {
		return l
	}
	if replicas < 1 {
		replicas = 1
	}
	l.shared = st
	l.fallback = NewLimiter(l.perIdentityRPS/float64(replicas), l.perTenantRPS/float64(replicas))
	return l
}

// The identity is caller-supplied, so a client rotating identities would otherwise grow the
// bucket map without bound. A bucket that has refilled to burst is indistinguishable from a new
// one, so sweeping it changes no decision; past the hard cap it sheds to half (arbitrary keys)
// (a fresh identity gets a full bucket anyway, so eviction never grants more than rotation does —
// the per-tenant bucket is what bounds a rotating caller).
const (
	limiterSweepAt  = 10_000
	limiterHardCap  = 50_000
	limiterSweepGap = time.Second
)

func NewLimiter(perIdentityRPS, perTenantRPS float64) *Limiter {
	if perIdentityRPS <= 0 || perTenantRPS <= 0 {
		return nil // disabled
	}
	return &Limiter{
		perIdentityRPS: perIdentityRPS,
		perTenantRPS:   perTenantRPS,
		identity:       map[string]*bucket{},
		tenant:         map[string]*bucket{},
		now:            time.Now,
	}
}

// Allow reports whether a request for (tenant, identity) can proceed. On
// rejection, `retryAfter` is a coarse upper bound on the wait until either
// bucket refills a single token — enough for a well-behaved SDK to back off.
// The refunding-tokens design prevents "steal" attacks where a caller rejected
// by identity would still drain the tenant bucket.
func (l *Limiter) Allow(tenant, identity string) (ok bool, retryAfter time.Duration) {
	if l == nil { // disabled
		return true, 0
	}
	if l.shared != nil && !l.shared.up() {
		return l.fallback.Allow(tenant, identity)
	}
	if l.shared != nil {
		keys := [2]string{l.shared.crypto.nameIn(tenant, "rate", "identity\x00"+identity),
			l.shared.crypto.nameIn(tenant, "rate", "tenant")}
		ctx, cancel := l.shared.ctx()
		ok, wait, err := l.shared.store.allowRate(ctx, keys, [2]float64{l.perIdentityRPS, l.perTenantRPS})
		cancel()
		if err == nil {
			if !ok && wait < time.Second/10 {
				wait = time.Second / 10
			}
			return ok, wait
		}
		l.shared.failed(err)
		return l.fallback.Allow(tenant, identity)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.identity) >= limiterSweepAt && now.Sub(l.lastSweep) >= limiterSweepGap {
		l.sweepLocked(now)
	}
	iOK, iWait := l.takeLocked(l.identity, identity, l.perIdentityRPS, now)
	if !iOK {
		return false, iWait
	}
	tOK, tWait := l.takeLocked(l.tenant, tenant, l.perTenantRPS, now)
	if !tOK {
		// Refund the identity token we optimistically consumed; a request that
		// tenant-throttled shouldn't burn per-identity budget too.
		if b := l.identity[identity]; b != nil {
			b.tokens += 1
		}
		return false, tWait
	}
	return true, 0
}

// takeLocked pulls one token from the named bucket, creating it lazily. Called
// with l.mu held.
func (l *Limiter) takeLocked(store map[string]*bucket, key string, rate float64, now time.Time) (bool, time.Duration) {
	burst := 2 * rate
	b, ok := store[key]
	if !ok {
		b = &bucket{tokens: burst, last: now}
		store[key] = b
	}
	// Refill: linear interpolation since last observation, capped at burst.
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return true, 0
	}
	// Fractional-token wait until we refill to 1.
	needed := 1 - b.tokens
	wait := time.Duration(needed / rate * float64(time.Second))
	if wait < time.Second/10 {
		wait = time.Second / 10 // never advise faster than 100ms; avoids busy-retry storms
	}
	return false, wait
}

// sweepLocked drops refilled buckets; if still at the hard cap, sheds down to half of it.
func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	burst := 2 * l.perIdentityRPS
	for k, b := range l.identity {
		if b.tokens+now.Sub(b.last).Seconds()*l.perIdentityRPS >= burst {
			delete(l.identity, k)
		}
	}
	if len(l.identity) < limiterHardCap {
		return
	}
	for k := range l.identity {
		if len(l.identity) <= limiterHardCap/2 {
			break
		}
		delete(l.identity, k)
	}
}
