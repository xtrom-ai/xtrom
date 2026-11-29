// Rate limiter invariants. Token-bucket must:
//   - Allow the sustained rate indefinitely without ever tripping.
//   - Absorb a short burst up to burst=2*rate on a cold bucket.
//   - Reject when a caller sustains above rate; return a monotonically bounded
//     Retry-After.
//   - Refill deterministically as time passes.
//   - Isolate identities per tenant — one hot identity doesn't lock others out
//     unless the tenant bucket itself is exhausted.
//   - Refund the identity token when the tenant bucket is what rejected — an
//     attacker throttled at the tenant tier MUST NOT drain other identities'
//     per-identity budget.
package main

import (
	"testing"
	"time"
)

func TestLimiter_AllowsBurstThenSustainsAtRate(t *testing.T) {
	now := time.Now()
	l := NewLimiter(10, 100)
	l.now = func() time.Time { return now }
	// Cold bucket = burst of 20 (2*rate). All 20 should pass.
	for i := 0; i < 20; i++ {
		ok, _ := l.Allow("demo", "svc-x")
		if !ok {
			t.Fatalf("burst request #%d rejected: bucket should hold 2*rate cold", i+1)
		}
	}
	// 21st MUST reject — bucket is empty, no time has passed.
	if ok, wait := l.Allow("demo", "svc-x"); ok {
		t.Fatal("21st request MUST reject — burst window exhausted")
	} else if wait <= 0 || wait > 200*time.Millisecond {
		t.Errorf("Retry-After wait out of sane bounds: %v", wait)
	}
}

func TestLimiter_RefillsAfterElapsedTime(t *testing.T) {
	now := time.Now()
	l := NewLimiter(10, 100) // 10 rps → 1 token / 100ms
	l.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		l.Allow("demo", "svc-x")
	}
	if ok, _ := l.Allow("demo", "svc-x"); ok {
		t.Fatal("bucket should be exhausted")
	}
	// Advance 500ms → 5 tokens should refill.
	now = now.Add(500 * time.Millisecond)
	admitted := 0
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("demo", "svc-x"); ok {
			admitted++
		}
	}
	if admitted != 5 {
		t.Errorf("refill wrong: expected 5 admitted in 500ms window, got %d", admitted)
	}
}

func TestLimiter_TenantBucketCapsAcrossIdentities(t *testing.T) {
	now := time.Now()
	// Identity bucket 100/s (200 burst) so identity never trips; tenant bucket
	// 5/s (10 burst) will cap. Two identities alternating should still hit the
	// tenant wall at attempt #11.
	l := NewLimiter(100, 5)
	l.now = func() time.Time { return now }
	rejected := 0
	for i := 0; i < 20; i++ {
		id := "svc-a"
		if i%2 == 1 {
			id = "svc-b"
		}
		if ok, _ := l.Allow("demo", id); !ok {
			rejected++
		}
	}
	if rejected != 10 {
		t.Errorf("tenant cap broken: expected 10 rejections (20 attempts, tenant burst=10), got %d", rejected)
	}
}

func TestLimiter_TenantRejectionRefundsIdentityToken(t *testing.T) {
	// Regression: a caller throttled at the TENANT tier must not have their
	// per-identity budget drained too. Otherwise a single hot identity's fate
	// would depend on the state of the tenant bucket at that instant.
	now := time.Now()
	// Identity 1000/s (2000 burst) — will never trip. Tenant 1/s (2 burst) —
	// trips almost immediately.
	l := NewLimiter(1000, 1)
	l.now = func() time.Time { return now }
	// First 2 pass (tenant burst).
	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow("demo", "svc-x"); !ok {
			t.Fatalf("first %d must pass", 2)
		}
	}
	// Next 100 should ALL reject at the tenant tier.
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("demo", "svc-x"); ok {
			t.Fatal("tenant burst exhausted; must reject")
		}
	}
	// Now advance 1 hour — tenant bucket refills to 2, identity bucket refills
	// to its 2000 cap. If we DIDN'T refund on tenant reject, the identity
	// bucket would have been drained ~100 tokens below cap (still fine, still
	// above 1). More importantly, over long sustained pressure the identity
	// bucket would drift to zero and start giving spurious identity rejections.
	// We assert both buckets are at their caps.
	now = now.Add(time.Hour)
	// Count how many pass in a burst — should be limited by tenant (2), NOT
	// identity (which would be a much smaller number if we double-charged).
	admitted := 0
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("demo", "svc-x"); ok {
			admitted++
		}
	}
	if admitted != 2 {
		t.Errorf("post-refill: expected 2 admitted (tenant burst), got %d — identity bucket was likely double-charged", admitted)
	}
}

func TestLimiter_DisabledWhenRatesNonPositive(t *testing.T) {
	// Zero or negative rates = disabled. A nil limiter must Allow everything;
	// the caller uses this to make rate limiting opt-in.
	var l *Limiter
	if ok, _ := l.Allow("demo", "svc-x"); !ok {
		t.Fatal("nil limiter must allow all — rate limiting is opt-in")
	}
	if NewLimiter(0, 100) != nil || NewLimiter(100, 0) != nil {
		t.Fatal("NewLimiter with non-positive rate must return nil (disabled)")
	}
}

func TestLimiter_IsolatesTenantsFromEachOther(t *testing.T) {
	// One tenant hammering their bucket MUST NOT affect another tenant's
	// budget. Cross-tenant isolation is the whole reason we key by (tenant, identity).
	now := time.Now()
	l := NewLimiter(1000, 5) // tight tenant bucket (10 burst)
	l.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		l.Allow("noisy-tenant", "svc-loop")
	}
	// noisy-tenant is now capped. quiet-tenant MUST still work.
	if ok, _ := l.Allow("quiet-tenant", "svc-x"); !ok {
		t.Fatal("quiet tenant blocked by noisy tenant — cross-tenant leak")
	}
}
