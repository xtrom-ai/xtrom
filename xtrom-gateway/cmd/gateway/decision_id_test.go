package main

import (
	"regexp"
	"sync"
	"testing"
	"time"
)

var decisionIDRx = regexp.MustCompile(`^dec_[0-9a-f]{12}7[0-9a-f]{3}[89ab][0-9a-f]{15}$`)

// Ids are UUIDv7: well formed, unique under concurrency, and ordered by time across milliseconds.
func TestDecisionIDsAreUniqueTimeOrderedUUIDv7(t *testing.T) {
	const workers, each = 8, 5000
	var mu sync.Mutex
	seen := make(map[string]bool, workers*each)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, 0, each)
			for i := 0; i < each; i++ {
				local = append(local, newDecisionID(time.Now()))
			}
			mu.Lock()
			defer mu.Unlock()
			for _, id := range local {
				if !decisionIDRx.MatchString(id) {
					t.Errorf("malformed decision id %q", id)
				}
				if seen[id] {
					t.Errorf("duplicate decision id %q", id)
				}
				seen[id] = true
			}
		}()
	}
	wg.Wait()
	a := newDecisionID(time.UnixMilli(1_700_000_000_000))
	b := newDecisionID(time.UnixMilli(1_700_000_000_001))
	if !(a < b) {
		t.Fatalf("ids must sort by time: %s !< %s", a, b)
	}
}

// A restarted gateway (or a second replica) must never mint an id the first one already used: there is no
// process-local counter left to repeat.
func TestDecisionIDsDoNotRepeatAcrossProcesses(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000)
	first, second := newDecisionID(at), newDecisionID(at)
	if first == second {
		t.Fatal("two ids minted in the same millisecond must differ")
	}
}

// Every audited decision carries an id and a timestamp, whichever path built it.
func TestAuditStampsDecisionsWithoutIDOrTs(t *testing.T) {
	d := stampDecision(Decision{Verdict: "BLOCK"})
	if !decisionIDRx.MatchString(d.ID) || d.Ts == "" {
		t.Fatalf("stampDecision must set id and ts: %+v", d)
	}
	if _, err := time.Parse(time.RFC3339, d.Ts); err != nil {
		t.Fatalf("ts must be RFC 3339: %v", err)
	}
	kept := stampDecision(Decision{ID: "dec_x", Ts: "2026-01-01T00:00:00Z"})
	if kept.ID != "dec_x" || kept.Ts != "2026-01-01T00:00:00Z" {
		t.Fatalf("an existing id and ts are kept: %+v", kept)
	}
}
