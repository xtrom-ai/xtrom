package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The durable ingest spool.

type spoolCP struct {
	srv  *httptest.Server
	up   atomic.Bool
	mu   sync.Mutex
	seen []float64 // the "n" field of every delivered event, in order
}

func newSpoolCP(t *testing.T) *spoolCP {
	c := &spoolCP{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var body struct {
			Events []map[string]any `json:"events"`
		}
		_ = json.Unmarshal(b, &body)
		c.mu.Lock()
		for _, e := range body.Events {
			c.seen = append(c.seen, e["n"].(float64))
		}
		c.mu.Unlock()
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// sinkOn builds a sink without its goroutine, so the test drives queue/deliver deterministically.
func sinkOn(cp *spoolCP, sp *spool) *IngestSink {
	return &IngestSink{url: cp.srv.URL + "/v1/ingest", token: "t", client: newCPClient(5 * time.Second), spool: sp}
}

func batchOf(from, n int) []any {
	b := make([]any, n)
	for i := range b {
		b[i] = map[string]any{"n": from + i}
	}
	return b
}

func TestAnOutageLosesNoDecisionsAndMemoryStaysBounded(t *testing.T) {
	cp := newSpoolCP(t)
	sp, err := newSpool(t.TempDir(), "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := sinkOn(cp, sp)
	const batches, per = 400, 50 // 20,000 decisions: four times the memory window
	for i := 0; i < batches; i++ {
		s.queue(batchOf(i*per, per))
		s.deliver(true)
	}
	if s.pendingN > ingestMaxPending || s.Dropped() != 0 {
		t.Fatalf("memory must stay bounded with nothing dropped: in memory %d, dropped %d", s.pendingN, s.Dropped())
	}
	cp.up.Store(true)
	s.until = time.Time{}
	s.deliver(true)
	if len(cp.seen) != batches*per {
		t.Fatalf("every decision delivered once the control plane is back: %d of %d", len(cp.seen), batches*per)
	}
	for i, n := range cp.seen {
		if int(n) != i {
			t.Fatalf("delivered out of order at %d: %v", i, n)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(sp.dir, "b-*.json")); len(files) != 0 || sp.bytes.Load() != 0 {
		t.Fatalf("the spool is empty after delivery: %d files, %d bytes", len(files), sp.bytes.Load())
	}
}

func TestAStoppedGatewaysBatchesAreAdoptedOnceAndDelivered(t *testing.T) {
	cp := newSpoolCP(t)
	root := t.TempDir()
	dead, _ := newSpool(root, "dead", 0)
	crashed := sinkOn(cp, dead)
	crashed.queue(batchOf(0, 50))
	crashed.queue(batchOf(50, 50)) // never delivered: the task was replaced
	old := time.Now().Add(-10 * time.Minute)
	_ = os.Chtimes(filepath.Join(dead.dir, spoolAliveFile), old, old)

	b1, _ := newSpool(root, "b1", 0)
	b2, _ := newSpool(root, "b2", 0)
	s1, s2 := sinkOn(cp, b1), sinkOn(cp, b2)
	now := time.Now()
	s1.spoolUpkeep(now)
	s2.spoolUpkeep(now)
	if len(s1.pending)+len(s2.pending) != 2 {
		t.Fatalf("exactly one live gateway adopts the batches: %d + %d", len(s1.pending), len(s2.pending))
	}
	cp.up.Store(true)
	s1.deliver(true)
	s2.deliver(true)
	if len(cp.seen) != 100 || cp.seen[0] != 0 || cp.seen[99] != 99 {
		t.Fatalf("the stopped gateway's decisions are delivered, in order: %v", len(cp.seen))
	}
	live, _ := newSpool(root, "live", 0) // a live gateway's directory is never adopted
	sinkOn(cp, live).queue(batchOf(0, 1))
	s1.lastAdopt = time.Time{}
	s1.spoolUpkeep(time.Now())
	if len(s1.pending) != 0 {
		t.Fatal("a live gateway's spool must not be adopted")
	}
}

func TestPastTheSpoolCapTheOldestAreShedAndCounted(t *testing.T) {
	cp := newSpoolCP(t)
	one, _ := json.Marshal(batchOf(200, 50))                  // the largest of the five
	sp, _ := newSpool(t.TempDir(), "c", int64(len(one))*3+10) // room for three batches
	s := sinkOn(cp, sp)
	for i := 0; i < 5; i++ {
		s.queue(batchOf(i*50, 50))
	}
	if s.Dropped() != 100 || len(s.pending) != 3 {
		t.Fatalf("two oldest batches shed and counted: dropped %d, kept %d", s.Dropped(), len(s.pending))
	}
	cp.up.Store(true)
	s.deliver(true)
	if len(cp.seen) != 150 || cp.seen[0] != 100 {
		t.Fatalf("the newest three are delivered: %d from %v", len(cp.seen), cp.seen[0])
	}
}
