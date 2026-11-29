package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// settingsSrv is a stub of GET /v1/settings that the kill-switch cache polls. Like the control plane, it
// sends an expiry (an hour out) whenever enforcement is off.
func settingsSrv(enabled *bool, statusCode int, calls *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			*calls++
		}
		if statusCode >= 500 {
			http.Error(w, "boom", statusCode)
			return
		}
		body := map[string]any{"tenant": "demo", "settings": map[string]any{}}
		if enabled != nil {
			body["settings"].(map[string]any)["enforcement_enabled"] = *enabled
			if !*enabled {
				body["settings"].(map[string]any)["enforcement_kill_expires_at"] = inAnHour()
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
}

func TestSettingsCache_DefaultsToEnforcingWhenControlPlaneMissingField(t *testing.T) {
	// If the settings payload doesn't include enforcement_enabled at all, the
	// cache must default to true. Fail-SAFE: never silently allow.
	srv := settingsSrv(nil, 200, nil)
	defer srv.Close()

	c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if !c.Enabled() {
		t.Fatalf("missing enforcement_enabled must default to true")
	}
}

func TestSettingsCache_HonorsExplicitFalse(t *testing.T) {
	// Customer has flipped the kill-switch off in the console; the cache
	// must report Enabled()=false so the gateway short-circuits to ALLOW.
	f := false
	srv := settingsSrv(&f, 200, nil)
	defer srv.Close()

	c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if c.Enabled() {
		t.Fatalf("explicit false must disable enforcement")
	}
}

func TestSettingsCache_ExpiredKillSwitchReenablesEnforcement(t *testing.T) {
	expired := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{"tenant": "demo", "settings": map[string]any{
			"enforcement_enabled":         false,
			"enforcement_kill_expires_at": expired,
			"enforcement_kill_reason":     "temporary break-glass",
		}}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()

	c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if !c.Enabled() {
		t.Fatalf("expired kill-switch must be treated as off/reenabled")
	}
}

func inAnHour() string { return time.Now().Add(time.Hour).UTC().Format(time.RFC3339) }

// The kill switch always ends, like monitor: "off" without an expiry, or with one that doesn't parse, is not
// honoured (a forged or truncated response must not switch enforcement off for good).
func TestSettingsCache_KillSwitchWithoutAValidExpiryKeepsEnforcing(t *testing.T) {
	for _, exp := range []any{nil, "", "next tuesday"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			settings := map[string]any{"enforcement_enabled": false}
			if exp != nil {
				settings["enforcement_kill_expires_at"] = exp
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant": "demo", "settings": settings})
		}))
		c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
		srv.Close()
		if err != nil {
			t.Fatalf("init: %v", err)
		}
		if !c.Enabled() {
			t.Fatalf("enforcement off with expiry %v must keep enforcing", exp)
		}
	}
}

func TestSettingsCache_FailsSafeWhenControlPlaneUnreachable(t *testing.T) {
	// Control plane is 5xx from the first call. First refresh fails, but the
	// cache MUST report Enabled()=true (fail-safe). A kill-switch that a
	// network partition can flip on is not a kill-switch.
	srv := settingsSrv(nil, 500, nil)
	defer srv.Close()

	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
	if !c.Enabled() {
		t.Fatalf("network failure must fail SAFE (keep enforcing)")
	}
}

func TestSettingsCache_StaleBeyondMaxStaleStillEnforces(t *testing.T) {
	// Even past maxStale, unreachable control plane must not silently disable
	// enforcement. Opposite of PolicyCache's fail-CLOSED (BLOCK): here we
	// fail SAFE (keep enforcing).
	f := false
	srv := settingsSrv(&f, 200, nil)

	c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 1*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if c.Enabled() {
		t.Fatalf("initial refresh with false must be honored: got Enabled()=true")
	}
	srv.Close() // now unreachable
	time.Sleep(5 * time.Millisecond)
	// After the next failed refresh, we're stale and errored -> must fail SAFE.
	_ = c.Refresh()
	if !c.Enabled() {
		t.Fatalf("stale+errored must default to enforcing (fail-safe)")
	}
}

func TestSettingsCache_PicksUpToggleOnRefresh(t *testing.T) {
	// Live update path: switch flips off in the control plane and the cache
	// picks it up on the next Refresh. Proves the poll loop honors changes,
	// not just the initial fetch.
	enabled := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := map[string]any{"enforcement_enabled": enabled}
		if !enabled {
			settings["enforcement_kill_expires_at"] = inAnHour()
		}
		body := map[string]any{"tenant": "demo", "settings": settings}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()

	c, err := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, nil)
	if err != nil || !c.Enabled() {
		t.Fatalf("initial state must be enabled")
	}
	enabled = false
	if err := c.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if c.Enabled() {
		t.Fatalf("refresh must pick up the toggle")
	}
}

func TestSettingsCache_NilReceiverAlwaysEnforces(t *testing.T) {
	// Deployments without a control plane URL never construct a cache; the
	// nil-receiver Enabled() must return true so the handler's short-circuit
	// (`if scache != nil && !scache.Enabled()`) is trivially skipped.
	var c *SettingsCache
	if !c.Enabled() {
		t.Fatalf("nil SettingsCache must report Enabled()=true")
	}
}

// With a policy key, the kill switch and monitor come only from the signed directive: plain fields edited in
// transit, a directive for another tenant, a forged signature or a replayed older directive all keep enforcing.
func TestSettingsCache_LoosensOnlyFromAVerifiedDirective(t *testing.T) {
	k, pemText := testKey(t)
	v := verifierFromPEM(t, pemText)
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body.Load().([]byte))
	}))
	defer srv.Close()
	directive := func(tenant string, enabled bool, mode string, signedAt int64) *signedBundle {
		p := map[string]any{"schema": directiveSchema, "tenant": tenant, "enforcement_enabled": enabled,
			"enforcement_kill_expires_at": nil, "workspace_mode": map[string]any{"mode": "enforce", "expires_at": nil},
			"signed_at": signedAt}
		if !enabled {
			p["enforcement_kill_expires_at"] = inAnHour()
		}
		if mode == "monitor" {
			p["workspace_mode"] = map[string]any{"mode": "monitor", "expires_at": inAnHour()}
		}
		b, _ := json.Marshal(p)
		return es256(t, k, b)
	}
	serve := func(d *signedBundle) {
		// The plain fields always claim "off" + monitor: only the directive may make them so.
		b, _ := json.Marshal(map[string]any{"tenant": "demo",
			"settings":       map[string]any{"enforcement_enabled": false, "enforcement_kill_expires_at": inAnHour()},
			"workspace_mode": map[string]any{"mode": "monitor", "expires_at": inAnHour()}, "directive": d})
		body.Store(b)
	}
	serve(nil)
	c, _ := NewSettingsCache(srv.URL, "demo", "", 30*time.Second, 300*time.Second, v)
	if !c.Enabled() || c.Monitor() {
		t.Fatal("no directive: plain fields must not loosen")
	}
	serve(directive("other", false, "monitor", 100))
	_ = c.Refresh()
	if !c.Enabled() || c.Monitor() {
		t.Fatal("a directive for another tenant must not loosen")
	}
	forged := directive("demo", false, "enforce", 100)
	forged.Sig = directive("demo", true, "enforce", 100).Sig
	serve(forged)
	_ = c.Refresh()
	if !c.Enabled() {
		t.Fatal("a directive whose signature doesn't match must not loosen")
	}
	serve(directive("demo", false, "enforce", 200))
	_ = c.Refresh()
	if c.Enabled() {
		t.Fatal("a valid signed kill switch must be honoured")
	}
	serve(directive("demo", true, "monitor", 300))
	_ = c.Refresh()
	if !c.Enabled() || !c.Monitor() {
		t.Fatal("a valid signed monitor window must be honoured")
	}
	serve(directive("demo", false, "enforce", 250)) // replay of an older directive
	_ = c.Refresh()
	if !c.Enabled() || c.Monitor() {
		t.Fatal("an older directive than the one accepted must not loosen")
	}
}
