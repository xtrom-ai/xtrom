package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorder is a control-plane stub that answers with a scripted status per request.
type recorder struct {
	mu     sync.Mutex
	events [][]map[string]any
	auth   []string
	status func(n int) (int, http.Header)
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Events []map[string]any `json:"events"`
	}
	b, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(b, &body)
	r.mu.Lock()
	r.events = append(r.events, body.Events)
	r.auth = append(r.auth, req.Header.Get("authorization"))
	n := len(r.events)
	r.mu.Unlock()
	code, h := 200, http.Header{}
	if r.status != nil {
		code, h = r.status(n)
	}
	for k, v := range h {
		w.Header()[k] = v
	}
	w.WriteHeader(code)
}

func (r *recorder) posts() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.events) }

func slowSink(url string) *IngestSink { return newIngestSinkTuned(url, "xtrom_dp_tok", 100, time.Hour) }

func TestIngestKeepsBatchOn5xxAndHonoursRetryAfter(t *testing.T) {
	rec := &recorder{status: func(n int) (int, http.Header) {
		if n == 1 {
			return 503, http.Header{"Retry-After": {"120"}}
		}
		return 200, nil
	}}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	s := slowSink(srv.URL)
	s.Emit(Decision{ID: "d1", Verdict: "BLOCK"})
	s.Flush(2 * time.Second)
	if s.pendingN != 1 {
		t.Fatalf("a failed batch must be kept, pending=%d", s.pendingN)
	}
	if w := time.Until(s.until); w < 110*time.Second || w > 120*time.Second {
		t.Fatalf("Retry-After not honoured: %s", w)
	}
	if s.Dropped() != 0 {
		t.Fatal("nothing should be dropped on a transient error")
	}
	s.Flush(2 * time.Second) // shutdown flush ignores the window once
	if rec.posts() != 2 || s.pendingN != 0 || rec.events[1][0]["id"] != "d1" {
		t.Fatalf("retry must redeliver the same batch: posts=%d pending=%d", rec.posts(), s.pendingN)
	}
}

func TestIngestPausesOnAuthFailureAndDropsUnacceptableBatches(t *testing.T) {
	code := 401
	rec := &recorder{status: func(int) (int, http.Header) { return code, nil }}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	s := slowSink(srv.URL)
	s.Emit(Decision{ID: "a"})
	s.Flush(2 * time.Second)
	if s.pendingN != 1 || time.Until(s.until) < 4*time.Minute {
		t.Fatalf("401 must keep evidence and pause: pending=%d until=%s", s.pendingN, time.Until(s.until))
	}
	s.Emit(Decision{ID: "b"})
	s.Flush(2 * time.Second) // one forced attempt, still 401
	code = 400
	s.until = time.Time{}
	s.Flush(2 * time.Second)
	if s.pendingN != 0 || s.Dropped() != 2 {
		t.Fatalf("a batch the server rejects must not wedge the queue: pending=%d dropped=%d", s.pendingN, s.Dropped())
	}
}

func TestIngestBacklogIsBoundedOldestShed(t *testing.T) {
	s := &IngestSink{}
	for i := 0; i < 120; i++ {
		b := make([]any, 50)
		b[0] = i
		s.queue(b)
	}
	if s.pendingN > ingestMaxPending {
		t.Fatalf("backlog unbounded: %d", s.pendingN)
	}
	if s.Dropped() != int64(120*50-s.pendingN) || s.pending[0].events[0] != 120-len(s.pending) {
		t.Fatalf("must shed the oldest batches and count them: dropped=%d first=%v", s.Dropped(), s.pending[0].events[0])
	}
}

func TestControlPlaneRedirectIsNeverFollowedWithTheToken(t *testing.T) {
	var leaked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("authorization") != "" {
			leaked.Add(1)
		}
		w.WriteHeader(200)
	}))
	defer evil.Close()
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer cp.Close()
	s := slowSink(cp.URL)
	s.Emit(Decision{ID: "x"})
	s.Flush(2 * time.Second)
	pc := &PolicyCache{controlPlaneURL: cp.URL, tenant: "t", agent: "a", authHeader: "Bearer x", httpClient: newCPClient(time.Second), ttl: time.Minute, maxStale: time.Minute}
	if pc.Refresh() == nil {
		t.Fatal("a redirected policy fetch must fail")
	}
	if leaked.Load() != 0 {
		t.Fatal("bearer token followed a redirect")
	}
	if s.pendingN != 1 {
		t.Fatal("redirect must keep the batch (operator must fix the URL)")
	}
}

func TestPolicyRefreshRejectsOversizeBodies(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"policy":{"capabilities":["` + strings.Repeat("a", cpMaxBody) + `"]}}`))
	}))
	defer big.Close()
	pc := &PolicyCache{controlPlaneURL: big.URL, tenant: "t", agent: "a", httpClient: newCPClient(5 * time.Second), ttl: time.Minute, maxStale: time.Minute}
	if err := pc.Refresh(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("want too-large error, got %v", err)
	}
}

func TestStaleCacheKicksAtMostOneRefresh(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(503)
	}))
	defer slow.Close()
	pc := &PolicyCache{controlPlaneURL: slow.URL, tenant: "t", agent: "a", httpClient: newCPClient(5 * time.Second), ttl: time.Minute, maxStale: time.Hour}
	old := minKickGap
	minKickGap = 0 // isolate the in-flight guard from the rate gap
	defer func() { minKickGap = old }()
	var wg sync.WaitGroup
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); pc.KickRefresh() }()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if n := hits.Load(); n != 1 {
		t.Fatalf("500 hot-path kicks against a slow control plane made %d refreshes", n)
	}
}

func TestLimiterMemoryIsBoundedUnderIdentityRotation(t *testing.T) {
	l := NewLimiter(100, 1e12)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 200_000; i++ {
		if i%1000 == 0 {
			now = now.Add(limiterSweepGap)
		}
		l.Allow("t", "id-"+strconv.Itoa(i))
	}
	if n := len(l.identity); n > limiterHardCap {
		t.Fatalf("identity buckets grew to %d", n)
	}
	// a hot identity is still limited after sweeps
	for i := 0; i < 300; i++ {
		l.Allow("t", "hot")
	}
	if ok, _ := l.Allow("t", "hot"); ok {
		t.Fatal("sweeping must not reset an active, drained bucket")
	}
}

func TestStopBeatIsDeliveredAfterQueuedDecisions(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	s := slowSink(srv.URL)
	l := &dataPlaneLoop{sink: s, every: time.Minute, instance: "gw-1"}
	s.Emit(Decision{ID: "last", Verdict: "ALLOW"})
	if !l.stopBeat("stopped", 2*time.Second) {
		t.Fatal("flush timed out")
	}
	var seq []string
	for _, b := range rec.events {
		for _, e := range b {
			if e["kind"] == "heartbeat" {
				seq = append(seq, "hb:"+e["status"].(string))
			} else {
				seq = append(seq, e["id"].(string))
			}
		}
	}
	if strings.Join(seq, ",") != "last,hb:stopped" {
		t.Fatalf("want decisions then the stopped beat, got %v", seq)
	}
}

func TestInstanceIDPrefersPodName(t *testing.T) {
	t.Setenv("XTROM_INSTANCE_ID", "xtrom-gateway-7d9f-abcde")
	if newInstanceID() != "xtrom-gateway-7d9f-abcde" {
		t.Fatal("XTROM_INSTANCE_ID must be used verbatim")
	}
	t.Setenv("XTROM_INSTANCE_ID", "bad id/with spaces")
	if id := newInstanceID(); id == "bad id/with spaces" || !instanceIDRx.MatchString(id) {
		t.Fatalf("invalid override must fall back: %q", id)
	}
}

func TestShutdownFitsTheRuntimeGraceWindow(t *testing.T) {
	t.Setenv("XTROM_SHUTDOWN_DELAY_MS", "")
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	d := shutdownDelay()
	dr, fl := shutdownBudgets()
	if d+dr+fl >= 30*time.Second {
		t.Fatalf("container shutdown %s must fit the 30s grace period", d+dr+fl)
	}
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "xtrom-gw")
	d = shutdownDelay()
	dr, fl = shutdownBudgets()
	if d != 0 || d+dr+fl > 2*time.Second {
		t.Fatalf("Lambda shutdown %s must fit its ~2s SIGTERM window", d+dr+fl)
	}
	t.Setenv("XTROM_SHUTDOWN_DELAY_MS", "1500")
	if shutdownDelay() != 1500*time.Millisecond {
		t.Fatal("explicit delay must win")
	}
}
