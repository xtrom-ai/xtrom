// Telemetry export — ships privacy-scrubbed decision events off the hot path.
// Decisions carry METADATA ONLY (id, ts, identity, action, verdict, layer, reason) — never
// raw args/secrets — so they can flow to the control plane (in prod: HTTP → API Gateway → SQS
// → Lambda ingest → DynamoDB). Emit is non-blocking: if the buffer is full it drops rather
// than ever stalling enforcement (resilience over completeness for telemetry).
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

type Sink interface{ Emit(Decision) }

// global sink; defaults to stdout audit, reconfigured in main().
var telemetry Sink = LogSink{}

func audit(d Decision) { telemetry.Emit(stampDecision(d)) }

// LogSink — structured stdout audit line (always on).
type LogSink struct{}

func (LogSink) Emit(d Decision) {
	b, _ := json.Marshal(d)
	log.Println("AUDIT " + string(b))
}

// HTTPSink — async delivery to a collector endpoint (the control-plane ingestion).
type HTTPSink struct {
	url    string
	client *http.Client
	ch     chan Decision
}

func NewHTTPSink(url string) *HTTPSink {
	s := &HTTPSink{url: url, client: &http.Client{Timeout: 5 * time.Second}, ch: make(chan Decision, 1000)}
	go s.run()
	return s
}

func (s *HTTPSink) run() {
	for d := range s.ch {
		b, _ := json.Marshal(d)
		req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(b))
		if err != nil {
			continue
		}
		req.Header.Set("content-type", "application/json")
		if resp, err := s.client.Do(req); err == nil {
			resp.Body.Close()
		}
	}
}

func (s *HTTPSink) Emit(d Decision) {
	d.Reason = "" // control-plane path: ship ReasonCode only, never the free-text reason (by-value, isolated)
	d.ClaimedIdentity = ""
	select {
	case s.ch <- d: // buffered, non-blocking
	default: // drop under backpressure — never block the enforcement path
	}
}

// IngestSink — the CROSS-PLANE interface, identical to the Python SDK's reporter: it batches
// decisions and POSTs {"events":[...]} to {control_plane}/v1/ingest with an enrollment-token
// Bearer auth. The control plane resolves the tenant FROM the token (never the body) and stamps it
// on every event, so an in-VPC gateway reports exactly like an in-process SDK — one ingest contract,
// one isolation model. Metadata only (the Decision shape is already scrubbed). Batches flush on size
// or a short interval; Emit is non-blocking and drops under backpressure (never stalls enforcement).
type IngestSink struct {
	url      string
	token    string
	client   *http.Client
	ch       chan any // Decision, or a non-decision data-plane event (heartbeat, tool_inventory)
	flushReq chan chan struct{}
	batch    int
	every    time.Duration
	dropped  atomic.Int64
	stream   string        // random per process: a restart starts a fresh count
	seq      atomic.Uint64 // decisions numbered so far

	// Owned by the run goroutine only (no locks): batches awaiting delivery, oldest first, and the
	// retry schedule. A failed POST keeps its batch instead of losing the evidence; the backlog is
	// bounded so a long control-plane outage costs a fixed amount of memory, never an OOM.
	pending  []pendingBatch
	pendingN int // events held in memory (a spooled batch past the memory window holds none)
	attempt  int
	until    time.Time

	spool     *spool // nil → memory only (XTROM_INGEST_SPOOL_DIR unset)
	lastAdopt time.Time
}

// pendingBatch is one sealed batch awaiting delivery: in memory, on disk, or both.
type pendingBatch struct {
	events []any  // nil when only on disk
	file   string // "" when not spooled
	n      int
}

const (
	ingestMaxPending = 5000 // events held across retries (~2-3 MB worst case)
	ingestBackoffMin = 2 * time.Second
	ingestBackoffMax = 5 * time.Minute
	ingestAuthPause  = 5 * time.Minute // 401/403: token revoked or rotated — keep evidence, stop hammering
	ingestRetryCap   = time.Hour
)

type ingestResult int

const (
	ingestOK     ingestResult = iota
	ingestRetry               // network, timeout, 408/425/429/5xx: transient
	ingestPause               // 401/403 or a redirect: needs an operator, keep the batch
	ingestReject              // any other 4xx: the server will never accept this batch
)

func NewIngestSink(controlPlaneURL, token string) *IngestSink {
	return newIngestSinkTuned(controlPlaneURL, token, 50, 2*time.Second)
}

func newIngestSinkTuned(controlPlaneURL, token string, batch int, every time.Duration) *IngestSink {
	return newIngestSinkSpooled(controlPlaneURL, token, batch, every, nil)
}

// newIngestSinkSpooled is the sink with a durable spool (nil → memory only); the spool belongs to its goroutine.
func newIngestSinkSpooled(controlPlaneURL, token string, batch int, every time.Duration, sp *spool) *IngestSink {
	s := &IngestSink{
		spool:    sp,
		url:      strings.TrimRight(controlPlaneURL, "/") + "/v1/ingest",
		token:    token,
		client:   newCPClient(5 * time.Second),
		ch:       make(chan any, 1000),
		flushReq: make(chan chan struct{}),
		batch:    batch,
		every:    every,
		stream:   newStreamID(),
	}
	go s.run()
	return s
}

func (s *IngestSink) run() {
	buf := make([]any, 0, s.batch)
	t := time.NewTicker(s.every)
	defer t.Stop()
	seal := func() {
		if len(buf) > 0 {
			s.queue(buf)
			buf = make([]any, 0, s.batch) // the sealed slice is retained until delivered
		}
	}
	for {
		select {
		case d, ok := <-s.ch:
			if !ok {
				seal()
				s.deliver(true)
				return
			}
			buf = append(buf, d)
			if len(buf) >= s.batch {
				seal()
				s.deliver(false)
			}
		case <-t.C:
			seal()
			s.spoolUpkeep(time.Now())
			s.deliver(false)
		case done := <-s.flushReq:
			for drained := false; !drained; {
				select {
				case d := <-s.ch:
					if buf = append(buf, d); len(buf) >= s.batch {
						seal()
					}
				default:
					drained = true
				}
			}
			seal()
			s.deliver(true)
			close(done)
		}
	}
}

// queue appends a sealed batch. With a spool it is written to disk first (durable before delivery), and memory
// keeps only the newest ingestMaxPending events: older spooled batches are read back when their turn comes.
// Without one, or past the spool's cap, the OLDEST batches are shed (counted as dropped).
func (s *IngestSink) queue(b []any) {
	pb := pendingBatch{events: b, n: len(b)}
	if s.spool != nil {
		f, err := s.spool.write(b)
		for f == "" && err == nil && s.dropOldestSpooled() { // over the spool's cap: make room, oldest first
			f, err = s.spool.write(b)
		}
		if err != nil {
			log.Printf("ingest spool: write failed, holding this batch in memory only: %v", err)
		}
		pb.file = f
	}
	s.pending = append(s.pending, pb)
	s.pendingN += pb.n
	for i := 0; s.pendingN > ingestMaxPending && i < len(s.pending)-1; i++ {
		p := &s.pending[i]
		if p.events == nil {
			continue
		}
		if p.file != "" { // on disk: free the memory, keep the evidence
			p.events = nil
			s.pendingN -= p.n
			continue
		}
		s.pendingN -= p.n // memory only: shed it
		s.dropped.Add(int64(p.n))
		s.pending = append(s.pending[:i], s.pending[i+1:]...)
		i--
	}
}

// dropOldestSpooled sheds the oldest spooled batch (counted as dropped). false when there is none.
func (s *IngestSink) dropOldestSpooled() bool {
	for i, p := range s.pending {
		if p.file == "" {
			continue
		}
		s.spool.remove(p.file)
		if p.events != nil {
			s.pendingN -= p.n
		}
		s.dropped.Add(int64(p.n))
		s.pending = append(s.pending[:i], s.pending[i+1:]...)
		return true
	}
	return false
}

// releaseFront frees the memory of a spooled front batch whose send failed: it is read back for the next try,
// so a long outage costs at most the memory window.
func (s *IngestSink) releaseFront() {
	if p := &s.pending[0]; p.file != "" && p.events != nil {
		p.events = nil
		s.pendingN -= p.n
	}
}

// spoolUpkeep keeps our directory alive and adopts batches stopped gateways left behind (once a minute).
func (s *IngestSink) spoolUpkeep(now time.Time) {
	if s.spool == nil {
		return
	}
	s.spool.touch(now)
	if now.Sub(s.lastAdopt) < time.Minute && !s.lastAdopt.IsZero() {
		return
	}
	s.lastAdopt = now
	files := s.spool.adopt(now)
	if len(files) == 0 {
		s.spool.cleanup()
		return
	}
	adopted := make([]pendingBatch, 0, len(files))
	for _, f := range files {
		adopted = append(adopted, pendingBatch{file: f, n: -1}) // count unknown until read
	}
	s.pending = append(adopted, s.pending...) // older evidence first
}

// deliver sends pending batches in order until one fails or the backoff window is open. force
// ignores the window once (shutdown flush).
func (s *IngestSink) deliver(force bool) {
	for len(s.pending) > 0 {
		if !force && time.Now().Before(s.until) {
			return
		}
		p := &s.pending[0]
		if p.events == nil && p.file != "" {
			ev, err := s.spool.read(p.file)
			if err != nil { // unreadable: nothing to send; count what we knew of it
				if p.n > 0 {
					s.dropped.Add(int64(p.n))
				}
				s.spool.remove(p.file)
				s.pending = s.pending[1:]
				continue
			}
			p.events = ev
			if p.n < 0 {
				p.n = len(ev)
			}
			s.pendingN += p.n
		}
		res, wait := s.send(p.events)
		switch res {
		case ingestOK, ingestReject:
			if res == ingestReject {
				s.dropped.Add(int64(p.n))
			}
			if p.file != "" {
				s.spool.remove(p.file)
			}
			s.pendingN -= p.n
			s.pending[0] = pendingBatch{}
			s.pending = s.pending[1:]
			s.attempt, s.until = 0, time.Time{}
			continue
		case ingestPause:
			s.attempt++
			s.until = time.Now().Add(ingestAuthPause)
			s.releaseFront()
		default:
			s.attempt++
			if wait <= 0 {
				wait = backoffDelay(s.attempt, ingestBackoffMin, ingestBackoffMax)
			}
			s.until = time.Now().Add(wait)
			s.releaseFront()
		}
		return
	}
	s.pending = nil // release the backing array once the backlog is clear
	if s.spool != nil {
		s.spool.cleanup()
	}
}

func (s *IngestSink) send(events []any) (ingestResult, time.Duration) {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return ingestReject, 0
	}
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return ingestReject, 0
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+s.token) // enrollment token → tenant resolved server-side
	req.Header.Set("x-xtrom-api-version", apiVersion)
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, errCPRedirect) {
			return ingestPause, 0
		}
		return ingestRetry, 0
	}
	defer drainClose(resp)
	switch c := resp.StatusCode; {
	case c >= 200 && c < 300:
		return ingestOK, 0
	case c == 401 || c == 403 || (c >= 300 && c < 400):
		return ingestPause, 0
	case c == 408 || c == 425 || c == 429 || c >= 500:
		return ingestRetry, retryAfter(resp.Header.Get("Retry-After"), ingestRetryCap)
	default:
		return ingestReject, 0
	}
}

// Flush delivers everything queued so far, making one attempt even inside a backoff window, and
// waits at most timeout. Used on shutdown so a rolling deploy doesn't lose in-flight evidence.
func (s *IngestSink) Flush(timeout time.Duration) bool {
	if s.flushReq == nil {
		return false
	}
	done := make(chan struct{})
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case s.flushReq <- done:
	case <-t.C:
		return false
	}
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// Emit stamps which enforcement point produced the decision (signals v2 `mediator`) unless the
// caller already did (the MCP proxy marks its own), then enqueues without ever blocking.
func (s *IngestSink) Emit(d Decision) {
	if d.Mediator == "" {
		d.Mediator = "gateway"
	}
	if d.MediatorVersion == "" {
		d.MediatorVersion = gatewayVersion
	}
	// The free-text Reason never crosses to the control plane: only the stable ReasonCode does.
	// This is the IngestSink (control-plane) copy; the local S3/Log audit sinks keep the full
	// decision (they run in the customer's environment). d is by-value, so this is isolated.
	d.Reason = ""
	d.ClaimedIdentity = "" // a caller-chosen string: local audit only
	d.Stream, d.Seq = s.stream, s.seq.Add(1)
	s.enqueue(d)
}

// Stream and LastSeq feed the heartbeat's delivery accounting: every numbered decision either
// reached the control plane or is counted in Dropped.
func (s *IngestSink) Stream() string  { return s.stream }
func (s *IngestSink) LastSeq() uint64 { return s.seq.Load() }

func newStreamID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// EmitEvent ships a non-decision data-plane event (heartbeat / tool_inventory) on the same
// authenticated, batched, drop-under-backpressure path as decisions.
func (s *IngestSink) EmitEvent(ev map[string]any) { s.enqueue(ev) }

// Dropped is the count of events shed (backpressure or failed delivery) — reported in heartbeats so
// telemetry loss is visible in the console instead of silently shrinking the numbers.
func (s *IngestSink) Dropped() int64 { return s.dropped.Load() }

func (s *IngestSink) enqueue(v any) {
	select {
	case s.ch <- v: // buffered, non-blocking
	default: // drop under backpressure — never block the enforcement path
		s.dropped.Add(1)
	}
}

// MultiSink fans a decision out to several sinks.
type MultiSink struct{ sinks []Sink }

func NewMultiSink(sinks ...Sink) *MultiSink { return &MultiSink{sinks: sinks} }

func (m *MultiSink) Emit(d Decision) {
	for _, s := range m.sinks {
		s.Emit(d)
	}
}
