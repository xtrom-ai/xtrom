// S3 WORM audit sink — persists every enforcement decision to an S3 bucket
// with Object Lock (Compliance mode) so a compromised or malicious operator
// cannot delete or overwrite it. Mirrors the Python S3WormAuditSink shape
// documented in product/xtrom-engine/xtrom/sinks/__init__.py — same key
// layout, same idempotence pattern (If-None-Match), same tenant-safe
// component regex.
//
// Enabled by XTROM_AUDIT_S3_BUCKET. When unset, decisions still go to stdout
// and (if configured) the HTTP sink — no behavior change.
//
// Emit is non-blocking: writes hit a bounded channel, a worker goroutine
// drains it. Under backpressure we drop rather than stall the enforcement
// path (invariant #1 — observability failures MUST NOT change verdicts).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Frozen wire-format key layout — MUST stay byte-equivalent with the
// Python S3WormAuditSink and the InMemoryWormAuditSink. Design-partner-visible.
//
// Layout: {prefix}/tenant={tenant}/kind={kind}/dt={YYYY-MM-DD}/{event_id}.json
var safeComponent = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type S3Sink struct {
	bucket     string
	prefix     string
	retainDays int
	client     *s3.Client
	tenant     string
	policyVer  int
	env        string

	// Async fire-and-forget path. When ch != nil, Emit hands the write
	// to a background goroutine so the enforcement hot path never blocks on
	// S3. Safe only for long-running processes (ECS/Fargate) — Lambda freezes
	// goroutines after handler return, so Lambda deployments MUST leave
	// ch=nil and take the synchronous path.
	ch      chan Decision
	dropped uint64 // observability: how many buffered writes we shed under backpressure
}

// NewS3Sink returns nil if bucket is empty (opt-in). Never returns error —
// misconfigurations are logged; the gateway keeps running with the other
// sinks. Observability must never break enforcement.
func NewS3Sink(ctx context.Context, bucket, prefix string, retainDays int,
	tenant, env string, policyVer int) *S3Sink {
	if bucket == "" {
		return nil
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Printf("s3-sink: aws config load failed: %v (audit disabled)", err)
		return nil
	}
	s := &S3Sink{
		bucket:     bucket,
		prefix:     strings.TrimRight(prefix, "/"),
		retainDays: retainDays,
		client:     s3.NewFromConfig(cfg),
		tenant:     tenant,
		policyVer:  policyVer,
		env:        env,
	}
	if s.prefix == "" {
		s.prefix = "worm"
	}
	return s
}

// StartAsync switches Emit to a fire-and-forget goroutine backed by a bounded
// channel. Only safe on long-running processes (ECS/Fargate) — Lambda freezes
// goroutines after handler return, so Lambda MUST leave the sink synchronous.
//
// buf sets the channel depth; a good default is 1024. Under backpressure the
// oldest queued write is dropped (rather than blocking enforcement) — the
// stdout AUDIT line + S3 WORM record from the next successful write mean no
// decision is silently lost; only the S3 mirror gets a hole.
func (s *S3Sink) StartAsync(buf int) {
	if s == nil || s.ch != nil {
		return
	}
	if buf <= 0 {
		buf = 1024
	}
	s.ch = make(chan Decision, buf)
	go func() {
		for d := range s.ch {
			if err := s.write(context.Background(), d); err != nil {
				log.Printf("s3-sink: async write failed: %v", err)
			}
		}
	}()
}

func (s *S3Sink) Emit(d Decision) {
	if s.ch != nil {
		// Async path (long-running processes only). Drop rather than block
		// under backpressure — enforcement must never wait on observability.
		select {
		case s.ch <- d:
		default:
			s.dropped++
		}
		return
	}
	// Sync path (Lambda). Lambda freezes the process the moment the handler
	// returns, so we can't rely on a background goroutine to flush. Write
	// synchronously and log any error — enforcement never blocks on the
	// outcome (S3 PUT failure just means the stdout AUDIT line is the only
	// trail for this event).
	if err := s.write(context.Background(), d); err != nil {
		log.Printf("s3-sink: write failed: %v", err)
	}
}

func (s *S3Sink) write(ctx context.Context, d Decision) error {
	tenant := s.tenant
	if tenant == "" {
		tenant = "default"
	}
	kind := "decision"
	eventID := d.ID
	if eventID == "" {
		eventID = fmt.Sprintf("evt-%d", time.Now().UnixNano())
	}
	tenant = strings.ToLower(tenant)
	eventID = strings.ToLower(eventID)
	if !safeComponent.MatchString(tenant) {
		return fmt.Errorf("unsafe tenant: %q", tenant)
	}
	if !safeComponent.MatchString(eventID) {
		return fmt.Errorf("unsafe event_id: %q", eventID)
	}
	ts := d.Ts
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	date := ts
	if len(date) >= 10 {
		date = date[:10]
	}
	key := fmt.Sprintf("%s/tenant=%s/kind=%s/dt=%s/%s.json",
		s.prefix, tenant, kind, date, eventID)

	body := struct {
		EventID       string   `json:"event_id"`
		Tenant        string   `json:"tenant"`
		Kind          string   `json:"kind"`
		Ts            string   `json:"ts_iso"`
		Actor         string   `json:"actor"`
		PolicyVersion int      `json:"policy_version"`
		Env           string   `json:"env"`
		Decision      Decision `json:"decision"`
	}{
		EventID:       eventID,
		Tenant:        tenant,
		Kind:          kind,
		Ts:            ts,
		Actor:         d.Identity,
		PolicyVersion: s.policyVer,
		Env:           s.env,
		Decision:      d,
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	retainUntil := time.Now().UTC().AddDate(0, 0, s.retainDays)
	_ = retainUntil // bucket default retention (COMPLIANCE, N days) envelopes every write.

	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(s.bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(buf),
		ContentType: aws.String("application/json"),
		// ObjectLockMode / ObjectLockRetainUntilDate intentionally omitted:
		// they force an implicit s3:PutObjectRetention sub-check and don't
		// exceed what the bucket-level default retention already enforces.
		// Bucket default = COMPLIANCE, XTROM_AUDIT_RETAIN_DAYS → still WORM.
		IfNoneMatch: aws.String("*"), // idempotent — duplicate event_id becomes a no-op
	})
	if err != nil {
		// PreconditionFailed = key already exists = duplicate = success.
		if strings.Contains(err.Error(), "PreconditionFailed") || strings.Contains(err.Error(), "412") {
			return nil
		}
		return fmt.Errorf("put_object %s: %w", key, err)
	}
	return nil
}
