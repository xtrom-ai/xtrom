package main

import "testing"

// Without a tokens file the gateway starts only on an explicit opt-out (design/GATEWAY-INBOUND-AUTH.md).
func TestInboundAuthOffNeedsAnExplicitOptOut(t *testing.T) {
	env := func(kv map[string]string) func(k, def string) string {
		return func(k, def string) string {
			if v, ok := kv[k]; ok {
				return v
			}
			return def
		}
	}
	for _, c := range []struct {
		kv   map[string]string
		want bool
	}{
		{map[string]string{}, false},
		{map[string]string{"XTROM_INBOUND_AUTH": "on"}, false},
		{map[string]string{"XTROM_INBOUND_AUTH": "0"}, false},
		{map[string]string{"XTROM_INBOUND_AUTH": "off"}, true},
		{map[string]string{"XTROM_INBOUND_AUTH": "OFF"}, true},
		{map[string]string{"XTROM_LOCAL_DEV": "1"}, true},
	} {
		if got := inboundOffAllowed(env(c.kv)); got != c.want {
			t.Errorf("%v: got %v, want %v", c.kv, got, c.want)
		}
	}
}

// ECS hands secrets to a container as environment variables, so the same lines can come from XTROM_INBOUND_TOKENS.
func TestInboundTokensFromTheEnvironment(t *testing.T) {
	a, err := loadInboundAuthInline("# agents\n" + tokenLine("svc-a", "tok-a"))
	if err != nil {
		t.Fatal(err)
	}
	initMetrics()
	for _, tok := range []string{"", "tok-wrong"} {
		if rec, _ := gated(t, a, staticDeps(), authorizeReq("svc-a", tok)); rec.Code != 401 {
			t.Fatalf("token %q: want 401, got %d", tok, rec.Code)
		}
	}
	if rec, dec := gated(t, a, staticDeps(), authorizeReq("svc-a", "tok-a")); rec.Code != 200 || dec.Identity != "svc-a" {
		t.Fatalf("valid token: want 200 for svc-a, got %d %+v", rec.Code, dec)
	}
	if a.reload(false) != nil {
		t.Fatal("inline tokens have no file to re-read")
	}
	for _, bad := range []string{"", "# only a comment\n", "svc-a not-hex"} {
		if _, err := loadInboundAuthInline(bad); err == nil {
			t.Errorf("%q must be refused (the gateway refuses to start)", bad)
		}
	}
}
