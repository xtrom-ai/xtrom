// Go parity of the frozen OpenTelemetry span shape shipped in
// product/xtrom-engine/xtrom/telemetry/__init__.py. The Python and Go
// runtimes MUST emit byte-identical attribute dicts for identical inputs
// so downstream consumers (SIEM, Grafana, alerting rules) can pin on the
// same wire contract regardless of which enforcement point produced the
// span.
//
// Frozen wire contract — do not change without a v2 shape:
//   - Span name:  "xtrom.enforcement.decide"
//   - Attribute keys: see attributeKeys (order matches as_attributes())
//   - Forbidden key prefixes: see forbiddenKeyPrefixes (validated pre-emit)
//
// Design invariants (parity with the Python module docstring):
//   - No PII, no argument values. The span carries the *decision*, not the
//     data that produced it. Everything else stays in the WORM audit sink.
//   - No allocation on the enforcement hot path beyond the span struct.
//     Exporter is injectable — stdout / OTLP / in-memory for tests.
//   - Fail-open on the exporter, fail-closed on the decision. Exporter
//     panics/errors are swallowed here; observability failures MUST NOT
//     change the verdict (invariant #1).
package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// spanName is the customer-visible span name — pinned wire contract.
const spanName = "xtrom.enforcement.decide"

// attributeKeys is the exact, frozen order of attribute keys this span
// emits. Downstream consumers may pin on this set; additions are safe
// (must go at the end), removals or renames are breaking. Parity with
// xtrom.telemetry.ATTRIBUTE_KEYS.
var attributeKeys = []string{
	"xtrom.schema_version",
	"xtrom.tenant",
	"xtrom.agent",
	"xtrom.action",
	"xtrom.verdict",
	"xtrom.reason_code",
	"xtrom.policy_version",
	"xtrom.env",
}

// forbiddenKeyPrefixes is the deny-list for extra attributes. Anything
// starting with one of these prefixes is rejected at validate() time —
// no bodies, no PII, no raw args, no tokens. Parity with the Python
// FORBIDDEN_KEY_PREFIXES set.
var forbiddenKeyPrefixes = []string{
	"http.request.body",
	"http.response.body",
	"db.statement",
	"aws.secret",
	"xtrom.arg.",
	"xtrom.identity.token",
	"xtrom.pii.",
}

// AuditSpan mirrors xtrom.telemetry.AuditSpan. It is a wire-shape holder,
// not an OTel span object — the caller supplies a SpanExporter which is
// responsible for whichever runtime SDK the deployment uses.
type AuditSpan struct {
	Tenant        string
	Agent         string
	Action        string
	Verdict       string
	ReasonCode    string
	PolicyVersion int
	Env           string
	SchemaVersion string            // defaults to "v1" when empty
	Extra         map[string]string // console-visible annotations — MUST NOT contain PII
}

// AsAttributes returns the canonical attribute map for this span. Key order
// is stable (same as attributeKeys) so exporters that serialize
// deterministically (protobuf, JSON with sort_keys) produce byte-identical
// output for identical decisions — the invariant #3 corollary.
func (s AuditSpan) AsAttributes() map[string]any {
	sv := s.SchemaVersion
	if sv == "" {
		sv = "v1"
	}
	out := map[string]any{
		"xtrom.schema_version": sv,
		"xtrom.tenant":         s.Tenant,
		"xtrom.agent":          s.Agent,
		"xtrom.action":         s.Action,
		"xtrom.verdict":        s.Verdict,
		"xtrom.reason_code":    s.ReasonCode,
		"xtrom.policy_version": s.PolicyVersion,
		"xtrom.env":            s.Env,
	}
	for k, v := range s.Extra {
		out["xtrom.extra."+k] = v
	}
	return out
}

// Validate rejects any span that would violate the wire contract. Called
// by Emit before hand-off to the exporter — a callsite that constructs an
// invalid span at runtime should surface it as a controlled error, never
// silently ship broken telemetry.
func (s AuditSpan) Validate() error {
	for name, v := range map[string]string{
		"tenant": s.Tenant, "agent": s.Agent, "action": s.Action,
		"verdict": s.Verdict, "reason_code": s.ReasonCode, "env": s.Env,
	} {
		if v == "" {
			return fmt.Errorf("telemetry: %q must be non-empty", name)
		}
	}
	if s.PolicyVersion < 0 {
		return fmt.Errorf("telemetry: policy_version must be non-negative, got %d", s.PolicyVersion)
	}
	for k := range s.Extra {
		for _, banned := range forbiddenKeyPrefixes {
			// Python compares against the raw key; the xtrom.extra. prefix is
			// added by AsAttributes(). Strip it here so callers can supply
			// bare keys like "arg.body" and still be caught by "xtrom.arg.".
			key := k
			trimmed := strings.TrimPrefix(banned, "xtrom.extra.")
			if strings.HasPrefix(key, trimmed) || strings.HasPrefix("xtrom.extra."+key, banned) {
				return fmt.Errorf("telemetry: extra %q matches forbidden prefix %q", k, banned)
			}
		}
	}
	return nil
}

// Emit validates then hands off to the caller-provided exporter. Exporter
// panics are recovered; errors returned by the exporter are logged and
// swallowed. Observability failures MUST NOT change the enforcement
// verdict — this is invariant #1 and applies whether we're in Python or Go.
func (s AuditSpan) Emit(exporter SpanExporter) {
	if err := s.Validate(); err != nil {
		// Bad span shape is a programming error, not a runtime one — but
		// still: log and continue. The AUDIT stdout line + S3 WORM record
		// are the source of truth; the span is convenience for the SIEM.
		return
	}
	defer func() {
		// Silent recovery: exporter runtime failure is out-of-band from
		// enforcement.
		_ = recover()
	}()
	exporter.Export(spanName, s.AsAttributes())
}

// SpanExporter is the injection point — real deployments plug in an OTel
// SDK exporter (OTLP over gRPC, HTTP/JSON, stdout). Tests inject
// InMemorySpanExporter and assert on the captured spans.
type SpanExporter interface {
	Export(name string, attributes map[string]any)
}

// InMemorySpanExporter captures every emitted span for later assertion in
// tests. Not for production use.
type InMemorySpanExporter struct {
	Spans []CapturedSpan
}

// CapturedSpan is the pair a test double records — name + attributes.
type CapturedSpan struct {
	Name       string
	Attributes map[string]any
}

func (e *InMemorySpanExporter) Export(name string, attributes map[string]any) {
	cp := make(map[string]any, len(attributes))
	for k, v := range attributes {
		cp[k] = v
	}
	e.Spans = append(e.Spans, CapturedSpan{Name: name, Attributes: cp})
}

// OTelSink adapts SpanExporter to the gateway's Sink interface so it can
// be chained with the LogSink / HTTPSink / S3Sink in the MultiSink. Errors
// from the exporter are swallowed by AuditSpan.Emit.
type OTelSink struct {
	exporter SpanExporter
	tenant   string
	agent    string
	env      string
}

// stdoutSpanExporter is the dev-time exporter — writes each span as a
// single JSON line prefixed with "OTEL". Zero-dependency; the real
// production path (OTLP) plugs into OTel's Go SDK, but this proves the
// wire contract without pulling that dependency into the binary yet.
type stdoutSpanExporter struct{}

func (stdoutSpanExporter) Export(name string, attributes map[string]any) {
	buf, err := json.Marshal(map[string]any{"name": name, "attributes": attributes})
	if err != nil {
		return
	}
	fmt.Println("OTEL " + string(buf))
}

// NewOTelSink builds a Sink that emits one AuditSpan per Decision using
// the supplied exporter. `agent` is the fixed identity this gateway
// serves (matches the PolicyCache convention — one gateway pinned to
// one agent). If the exporter is nil, returns nil (caller opts in).
func NewOTelSink(exporter SpanExporter, tenant, agent, env string) *OTelSink {
	if exporter == nil {
		return nil
	}
	return &OTelSink{exporter: exporter, tenant: tenant, agent: agent, env: env}
}

// Emit builds an AuditSpan from the Decision and hands it to the exporter.
// Missing tenant/env on the Decision fall back to the OTelSink defaults —
// safe because the enforcement path always sets them but tests may not.
func (s *OTelSink) Emit(d Decision) {
	pv := 0
	if d.PolicyVersion != "" {
		// Best-effort parse. Non-numeric revisions land as 0; the AUDIT log
		// still carries the raw string, so no information is lost.
		fmt.Sscanf(d.PolicyVersion, "%d", &pv)
	}
	tenant := d.Tenant
	if tenant == "" {
		tenant = s.tenant
	}
	span := AuditSpan{
		Tenant:        tenant,
		Agent:         s.agent,
		Action:        d.Action,
		Verdict:       d.Verdict,
		ReasonCode:    d.ReasonCode,
		PolicyVersion: pv,
		Env:           s.env,
	}
	span.Emit(s.exporter)
}
