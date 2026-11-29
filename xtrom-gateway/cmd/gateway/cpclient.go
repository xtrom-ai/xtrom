// Control-plane HTTP plumbing shared by every gateway → control-plane call (ingest, policy, settings,
// MCP pins). One place enforces the properties a bearer-token client must have:
//
//   - Never follow redirects. The enrollment token goes to the configured origin and nowhere else;
//     a 3xx is reported as a failure, not chased (a hijacked DNS/proxy can't harvest the token).
//   - Bounded response bodies. A misbehaving or hostile endpoint can't OOM the gateway.
//   - Drain before close, so keep-alive connections are reused instead of re-handshaking TLS on
//     every 2-second ingest batch.
package main

import (
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

const (
	cpMaxBody   = 4 << 20 // largest control-plane response we will read (policy bundles, pins)
	cpDrainBody = 64 << 10
)

var errCPRedirect = errors.New("control plane redirected; refusing to follow with credentials")

func newCPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 4
	tr.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errCPRedirect
		},
	}
}

// readCPBody reads at most cpMaxBody bytes; a larger body is an error (never a truncated parse).
func readCPBody(resp *http.Response) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, cpMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > cpMaxBody {
		return nil, errors.New("control plane response too large")
	}
	return b, nil
}

// drainClose discards a small remainder so the connection returns to the pool, then closes.
func drainClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, cpDrainBody))
	_ = resp.Body.Close()
}

// retryAfter parses a Retry-After seconds value, capped; 0 when absent or not a positive integer.
func retryAfter(h string, max time.Duration) time.Duration {
	n, err := strconv.Atoi(h)
	if err != nil || n <= 0 {
		return 0
	}
	d := time.Duration(n) * time.Second
	if d > max {
		return max
	}
	return d
}

// backoffDelay is capped exponential backoff with full jitter in [base/2, base], so a fleet of
// gateways that lost the control plane together doesn't retry in lockstep when it returns.
func backoffDelay(attempt int, min, max time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := min
	for i := 1; i < attempt && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // #nosec G404 -- backoff jitter, not a security value
}
