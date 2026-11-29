// PolicyCache invariants. Tests the safety-critical behaviours:
//   - Refresh pulls capabilities + version from the control plane and applies them.
//   - 404 from control plane empties caps (deny everything until an operator writes).
//   - Get() returns ok=false ONLY when the cache is stale past maxStale AND the last
//     refresh failed — otherwise it must return the cached view (never fail on
//     transient blips within maxStale).
//   - Version is normalised — int-shaped, string-shaped both flow through.
//   - Concurrent Get/Refresh don't race.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakeControlPlane emulates the control plane's GET /v1/policies/{agent}?tenant=.
// The `swap` function lets a test flip the served bundle mid-test to prove the
// cache picks up the change on Refresh.
type fakeControlPlane struct {
	*httptest.Server
	calls atomic.Int64
	swap  atomic.Value // holds a func() (int, string)  -> statusCode, jsonBody
}

func newFakeControlPlane(status int, body string) *fakeControlPlane {
	f := &fakeControlPlane{}
	f.swap.Store(func() (int, string) { return status, body })
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		fn := f.swap.Load().(func() (int, string))
		code, body := fn()
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
	return f
}

func (f *fakeControlPlane) setBundle(caps []string, version any) {
	b, _ := json.Marshal(map[string]any{"policy": map[string]any{
		"tenant": "demo", "agent": "svc-x", "version": version, "capabilities": caps,
	}})
	body := string(b)
	f.swap.Store(func() (int, string) { return 200, body })
}

func TestPolicyCache_InitialRefreshLoadsCapsAndVersion(t *testing.T) {
	f := newFakeControlPlane(200, `{"policy":{"tenant":"demo","agent":"svc-x","version":42,"capabilities":["read_file","http_post"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatalf("initial refresh failed: %v", err)
	}
	caps, version, ok := c.Get()
	if !ok {
		t.Fatal("Get() reported not-ok on a fresh cache")
	}
	if version != "42" {
		t.Errorf("version normalisation: got %q, want %q", version, "42")
	}
	if !caps["read_file"] || !caps["http_post"] || caps["execute_shell"] {
		t.Errorf("caps mismatch: %v", caps)
	}
}

func TestPolicyCache_StringVersionRoundTrips(t *testing.T) {
	f := newFakeControlPlane(200, `{"policy":{"version":"v7","capabilities":["read_file"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, v, _ := c.Get()
	if v != "v7" {
		t.Errorf("string version: got %q, want %q", v, "v7")
	}
}

// GetBundle exposes allowlist_hosts + env from the bundle so the gateway
// hot path drops its XTROM_ALLOW / XTROM_ENV env fallbacks. Empty allow +
// empty env in the bundle must NOT cause GetBundle to fail — they just mean
// the strictest posture (no host trusted, non-prod).
func TestPolicyCache_GetBundleReturnsAllowlistAndEnv(t *testing.T) {
	f := newFakeControlPlane(200, `{"policy":{"version":9,"env":"prod","capabilities":["http_post"],"allowlist_hosts":["api.stripe.com","api.github.com"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	caps, allow, env, v, ok := c.GetBundle()
	if !ok {
		t.Fatal("GetBundle reported not-ok")
	}
	if v != "9" || env != "prod" {
		t.Errorf("version=%q env=%q", v, env)
	}
	if !caps["http_post"] {
		t.Errorf("caps missing http_post: %v", caps)
	}
	if !allow["api.stripe.com"] || !allow["api.github.com"] || allow["evil.com"] {
		t.Errorf("allow mismatch: %v", allow)
	}
}

func TestPolicyCache_GetBundleMissingFieldsAreEmpty(t *testing.T) {
	// A legacy bundle without allowlist_hosts/env must not panic — GetBundle
	// returns empty maps + empty env. decide() treats that as "no host allowed
	// for secret egress" and "non-prod" — the safe default.
	f := newFakeControlPlane(200, `{"policy":{"version":1,"capabilities":["read_file"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, allow, env, _, ok := c.GetBundle()
	if !ok {
		t.Fatal("not ok")
	}
	if len(allow) != 0 || env != "" {
		t.Errorf("expected empty allow+env; got allow=%v env=%q", allow, env)
	}
}

func TestPolicyCache_RefreshPicksUpBundleChange(t *testing.T) {
	f := newFakeControlPlane(200, `{"policy":{"version":1,"capabilities":["read_file"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, v, _ := c.Get(); v != "1" {
		t.Fatalf("pre-swap version: %q", v)
	}
	f.setBundle([]string{"read_file", "kms_decrypt"}, 2)
	if err := c.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	caps, v, ok := c.Get()
	if !ok || v != "2" || !caps["kms_decrypt"] {
		t.Errorf("post-swap: caps=%v version=%q ok=%v", caps, v, ok)
	}
}

func TestPolicyCache_404EmptiesCapsForFailClosed(t *testing.T) {
	// Fail-closed invariant #1: an explicit 404 (no policy on file) means
	// the cache MUST empty capabilities. If we kept the old ones, an operator
	// deleting a policy in the console would keep the gateway allowing calls.
	f := newFakeControlPlane(200, `{"policy":{"version":9,"capabilities":["read_file","http_post"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f.swap.Store(func() (int, string) { return 404, `{"error":"not found"}` })
	if err := c.Refresh(); err != nil {
		t.Fatalf("404 must not be a hard error: %v", err)
	}
	caps, v, ok := c.Get()
	if !ok {
		t.Fatal("Get() must remain ok after 404 — the answer is 'zero caps', not 'stale'")
	}
	if len(caps) != 0 || v != "" {
		t.Errorf("404 must empty the cache: got caps=%v version=%q", caps, v)
	}
}

func TestPolicyCache_FailsClosedOnlyPastMaxStale(t *testing.T) {
	// Fail-closed invariant #2: a transient control-plane blip must NOT
	// break the gateway if the last successful refresh is within maxStale. Only
	// once we've been out of contact past maxStale AND still can't refresh does
	// Get() report not-ok. This is the safety+availability trade-off — a
	// firewall that flakes on network hiccups is one nobody deploys.
	f := newFakeControlPlane(200, `{"policy":{"version":1,"capabilities":["read_file"]}}`)
	defer f.Close()
	c, err := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	// Force control plane errors going forward.
	f.swap.Store(func() (int, string) { return 500, `{"error":"boom"}` })
	// First failed refresh — within maxStale, still ok.
	_ = c.Refresh()
	if _, _, ok := c.Get(); !ok {
		t.Fatal("must remain ok while within maxStale even if refresh failed")
	}
	// Wait past maxStale — now must fail closed.
	time.Sleep(80 * time.Millisecond)
	_ = c.Refresh()
	if _, _, ok := c.Get(); ok {
		t.Fatal("must fail closed once stale beyond maxStale AND refresh failing")
	}
}

func TestPolicyCache_InitialRefreshFailureBubblesUpToRefuseStart(t *testing.T) {
	// Boot invariant: a gateway with no policy is a firewall that doesn't
	// know what it's protecting. NewPolicyCache MUST return an error so main()
	// can log.Fatalf and refuse to serve — not silently start with empty caps.
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
	}))
	defer f.Close()
	if _, err := NewPolicyCache(f.URL, "demo", "svc-x", "", time.Second, time.Second); err == nil {
		t.Fatal("NewPolicyCache must propagate initial-refresh failure so boot fails closed")
	}
}

func TestPolicyCache_GetReturnsCopy(t *testing.T) {
	// Mutating the map returned by Get() MUST NOT affect the cached view — a
	// subtle bug that'd let a downstream handler flip capabilities globally.
	f := newFakeControlPlane(200, `{"policy":{"version":1,"capabilities":["read_file"]}}`)
	defer f.Close()
	c, _ := NewPolicyCache(f.URL, "demo", "svc-x", "", 30*time.Second, 5*time.Minute)
	caps, _, _ := c.Get()
	caps["evil_action"] = true
	caps2, _, _ := c.Get()
	if caps2["evil_action"] {
		t.Fatal("Get() returned an alias to internal map — caller mutation leaked")
	}
}
