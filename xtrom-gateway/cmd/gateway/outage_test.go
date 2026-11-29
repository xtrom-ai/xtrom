package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Outage resilience (design/OUTAGE-RESILIENCE.md): a verified signed bundle stays in force for the window the
// workspace signed into it, counted from the last successful refresh; past it, every call fails closed. The
// last verified bundle survives a restart only with a valid signature and window.

func offlinePayload(signedAt, maxOffline int64, caps []string) []byte {
	b, _ := json.Marshal(map[string]any{
		"schema_version": 2, "tenant": "demo", "agent": "svc-x", "version": 3,
		"capabilities": caps, "allowlist_hosts": []string{}, "env": "prod",
		"sensitivity_overrides": map[string]string{}, "signed_at": signedAt, "max_offline_seconds": maxOffline,
	})
	return b
}

// outageCache serves a signed bundle with the given window, builds a verifying cache (maxStale 1 min), then
// makes the control plane fail.
func outageCache(t *testing.T, maxOffline int64, file string) (*PolicyCache, *fakeControlPlane) {
	t.Helper()
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	t.Cleanup(f.Close)
	f.serveSigned(es256(t, k, offlinePayload(100, maxOffline, []string{"read_file"})), nil)
	c, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file)
	if err != nil {
		t.Fatal(err)
	}
	f.swap.Store(func() (int, string) { return 503, `{"error":"down"}` })
	_ = c.Refresh()
	return c, f
}

func ageCache(c *PolicyCache, age time.Duration) {
	c.mu.Lock()
	c.lastRefreshOK = time.Now().Add(-age)
	c.mu.Unlock()
}

func TestOutage_SignedPolicyStaysInForceForItsWindowThenFailsClosed(t *testing.T) {
	c, _ := outageCache(t, 3600, "")
	ageCache(c, 10*time.Minute) // well past maxStale (1 min), inside the signed hour
	if caps, v, ok := c.Get(); !ok || !caps["read_file"] || v != "3" {
		t.Fatalf("within the signed window the bundle must stay in force: caps=%v v=%q ok=%v", caps, v, ok)
	}
	if s, until := c.PolicyState(); s != "offline" || until.IsZero() {
		t.Fatalf("state = %q until %v, want offline", s, until)
	}
	ageCache(c, 61*time.Minute)
	if _, _, ok := c.Get(); ok {
		t.Fatal("past the signed window every call must fail closed")
	}
	if _, _, _, _, ok := c.GetBundle(); ok {
		t.Fatal("GetBundle must fail closed too")
	}
	if s, _ := c.PolicyState(); s != "expired" {
		t.Fatalf("state = %q, want expired", s)
	}
}

func TestOutage_WindowIsCappedAndAbsentMeansMaxStaleOnly(t *testing.T) {
	c, _ := outageCache(t, 30*24*3600, "") // a payload claiming 30 days gets 7
	ageCache(c, 8*24*time.Hour)
	if _, _, ok := c.Get(); ok {
		t.Fatal("no bundle is honoured offline for more than 7 days")
	}
	c, _ = outageCache(t, 0, "") // signed before this feature: the old 5-minute rule
	ageCache(c, 2*time.Minute)
	if _, _, ok := c.Get(); ok {
		t.Fatal("a bundle without a signed window must fail closed past maxStale, as before")
	}
}

func TestOutage_AFreshRefreshEndsOfflineState(t *testing.T) {
	c, f := outageCache(t, 3600, "")
	ageCache(c, 10*time.Minute)
	k, pub := testKey(t)
	c.verifier = verifierFromPEM(t, pub)
	f.serveSigned(es256(t, k, offlinePayload(200, 3600, []string{"read_file"})), nil)
	if err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if s, _ := c.PolicyState(); s != "" {
		t.Fatalf("after a successful refresh the state must be fresh, got %q", s)
	}
}

func TestOutage_LastVerifiedBundleSurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	k, pub := testKey(t)
	f := newFakeControlPlane(200, "{}")
	defer f.Close()
	signed := time.Now().Add(-time.Minute).Unix()
	f.serveSigned(es256(t, k, offlinePayload(signed, 3600, []string{"read_file"})), nil)
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the verified bundle must be kept owner-only: %v %v", st, err)
	}

	// Restart during an outage: starts on the kept bundle, offline.
	f.swap.Store(func() (int, string) { return 503, `{"error":"down"}` })
	c, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file)
	if err != nil {
		t.Fatalf("restart with a valid kept bundle must start: %v", err)
	}
	if caps, v, ok := c.Get(); !ok || !caps["read_file"] || v != "3" {
		t.Fatalf("kept bundle not in force: caps=%v v=%q ok=%v", caps, v, ok)
	}

	// Someone edits the kept file to grant more: the signed payload is swapped, the signature kept. Same key,
	// so only the signature check can refuse it.
	raw, _ := os.ReadFile(file)
	var kept keptPolicy
	_ = json.Unmarshal(raw, &kept)
	var env map[string]map[string]any
	_ = json.Unmarshal(kept.Body, &env)
	sb := env["policy"]["signed_bundle"].(map[string]any)
	sb["payload"] = base64.StdEncoding.EncodeToString(offlinePayload(signed, 3600, []string{"read_file", "execute_shell"}))
	kept.Body, _ = json.Marshal(env)
	b, _ := json.Marshal(kept)
	_ = os.WriteFile(file, b, 0o600)
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file); err == nil {
		t.Fatal("a kept bundle whose signature doesn't verify must not be loaded")
	}

	// A kept bundle older than its signed window: refused.
	_ = json.Unmarshal(raw, &kept) // the original, valid copy
	kept.FetchedAt = time.Now().Add(-2 * time.Hour).Unix()
	b, _ = json.Marshal(kept)
	_ = os.WriteFile(file, b, 0o600)
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file); err == nil {
		t.Fatal("a kept bundle past its signed window must not be loaded")
	}

	// Rollback: a genuinely signed but old bundle written back with a fresh fetch time. The window counts from
	// the signature, so it is refused.
	old := time.Now().Add(-2 * time.Hour).Unix()
	f.serveSigned(es256(t, k, offlinePayload(old, 3600, []string{"read_file", "execute_shell"})), nil)
	oldFile := filepath.Join(t.TempDir(), "old.json")
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), oldFile); err != nil {
		t.Fatal(err)
	}
	rawOld, _ := os.ReadFile(oldFile)
	_ = json.Unmarshal(rawOld, &kept)
	kept.FetchedAt = time.Now().Unix()
	b, _ = json.Marshal(kept)
	_ = os.WriteFile(file, b, 0o600)
	f.swap.Store(func() (int, string) { return 503, `{"error":"down"}` })
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, verifierFromPEM(t, pub), file); err == nil {
		t.Fatal("an old signed bundle with a fresh fetch time must not be loaded: the window counts from its signature")
	}
}

func TestOutage_RemovedPolicyDropsTheKeptCopy(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	c, f := outageCache(t, 3600, file)
	f.swap.Store(func() (int, string) { return 404, `{"error":"no policy"}` })
	if err := c.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("a removed policy must not come back from the kept copy after a restart")
	}
}

func TestOutage_UnverifiedPolicyIsNeverKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	f := newFakeControlPlane(200, `{"policy":{"version":1,"capabilities":["read_file"]}}`)
	defer f.Close()
	if _, err := NewPersistentPolicyCache(f.URL, "demo", "svc-x", "", time.Minute, time.Minute, nil, file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("an unverified policy must never be written for reuse")
	}
}

func TestOutage_DecisionsSayTheyWereMadeOffline(t *testing.T) {
	initMetrics()
	d := staticDeps()
	d.policyOffline = func() bool { return true }
	_, dec := gated(t, nil, d, authorizeReq("svc-a", ""))
	if !dec.PolicyOffline {
		t.Fatal("a decision made on last-known-good policy must say so (policy_offline)")
	}
}
