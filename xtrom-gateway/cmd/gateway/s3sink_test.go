// S3Sink async mode. Fargate runs long-lived so goroutines drain
// safely; Lambda freezes them, so we ONLY switch to async on the ECS/
// Fargate deployment (opt-in via XTROM_S3_SINK_ASYNC=1).
package main

import (
	"testing"
	"time"
)

func TestS3Sink_StartAsyncIsNilSafe(t *testing.T) {
	// Guardrail — StartAsync on a nil sink (i.e. XTROM_AUDIT_S3_BUCKET unset)
	// must not panic. The alpha default has bucket unset when auditing is off.
	var s *S3Sink
	s.StartAsync(16) // must not panic
}

func TestS3Sink_AsyncDropsUnderBackpressure(t *testing.T) {
	// Under backpressure the sink drops rather than blocks. Enforcement MUST
	// NOT wait on observability — invariant #1.
	s := &S3Sink{ch: make(chan Decision, 1)}
	// Fill the buffer; second send must not block, must increment dropped.
	s.Emit(Decision{ID: "d1"})
	s.Emit(Decision{ID: "d2"}) // buffer full → dropped
	// Give the (nonexistent) drainer a tick to prove we didn't deadlock —
	// we never started a drain goroutine so d1 stays queued.
	select {
	case <-s.ch:
		// success — d1 is there
	case <-time.After(50 * time.Millisecond):
		t.Fatal("first write should still be in the buffer")
	}
	if s.dropped != 1 {
		t.Errorf("expected dropped=1 for the second write, got %d", s.dropped)
	}
}

func TestS3Sink_StartAsyncIsIdempotent(t *testing.T) {
	// Calling StartAsync twice must not create a second channel + drain
	// goroutine (would leak; would race). The second call is a no-op.
	s := &S3Sink{bucket: "x"} // client nil is fine — we never send to ch here
	s.StartAsync(4)
	first := s.ch
	s.StartAsync(64)
	if s.ch != first {
		t.Error("StartAsync must be idempotent (same channel reused)")
	}
}
