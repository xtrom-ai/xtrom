// Parity tests for the frozen OTel span shape. Every assertion here
// mirrors an assertion in
// product/xtrom-engine/tests/test_telemetry.py so the two runtimes emit
// byte-identical spans for identical decisions.
package main

import (
	"reflect"
	"testing"
)

func TestAuditSpan_SpanNameAndKeysAreFrozen(t *testing.T) {
	if spanName != "xtrom.enforcement.decide" {
		t.Fatalf("span name is a wire contract; got %q", spanName)
	}
	want := []string{
		"xtrom.schema_version",
		"xtrom.tenant",
		"xtrom.agent",
		"xtrom.action",
		"xtrom.verdict",
		"xtrom.reason_code",
		"xtrom.policy_version",
		"xtrom.env",
	}
	if !reflect.DeepEqual(attributeKeys, want) {
		t.Errorf("attribute keys drift from Python:\ngot  %v\nwant %v", attributeKeys, want)
	}
}

func TestAuditSpan_AsAttributesMatchesPythonShape(t *testing.T) {
	s := AuditSpan{
		Tenant: "demo", Agent: "svc-x", Action: "http_post",
		Verdict: "BLOCK", ReasonCode: "ifc.untrusted_to_sink",
		PolicyVersion: 7, Env: "prod",
	}
	attrs := s.AsAttributes()
	want := map[string]any{
		"xtrom.schema_version": "v1",
		"xtrom.tenant":         "demo",
		"xtrom.agent":          "svc-x",
		"xtrom.action":         "http_post",
		"xtrom.verdict":        "BLOCK",
		"xtrom.reason_code":    "ifc.untrusted_to_sink",
		"xtrom.policy_version": 7,
		"xtrom.env":            "prod",
	}
	if !reflect.DeepEqual(attrs, want) {
		t.Errorf("shape drift:\ngot  %v\nwant %v", attrs, want)
	}
}

func TestAuditSpan_ValidateRejectsEmptyRequired(t *testing.T) {
	base := AuditSpan{Tenant: "a", Agent: "b", Action: "c", Verdict: "ALLOW",
		ReasonCode: "policy.allow", Env: "prod"}
	if err := base.Validate(); err != nil {
		t.Fatalf("baseline should validate: %v", err)
	}
	for _, mut := range []func(s *AuditSpan){
		func(s *AuditSpan) { s.Tenant = "" },
		func(s *AuditSpan) { s.Agent = "" },
		func(s *AuditSpan) { s.Action = "" },
		func(s *AuditSpan) { s.Verdict = "" },
		func(s *AuditSpan) { s.ReasonCode = "" },
		func(s *AuditSpan) { s.Env = "" },
	} {
		s := base
		mut(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("expected validation failure on empty required field: %+v", s)
		}
	}
}

func TestAuditSpan_ValidateRejectsForbiddenExtras(t *testing.T) {
	base := AuditSpan{Tenant: "a", Agent: "b", Action: "c", Verdict: "ALLOW",
		ReasonCode: "policy.allow", Env: "prod"}
	// Parity with test_telemetry.py — anything smelling of body / secret /
	// arg value / token / pii is rejected before the exporter is called.
	for _, banned := range []string{
		"http.request.body",
		"aws.secret.key",
		"xtrom.arg.body",
		"xtrom.identity.token",
		"xtrom.pii.email",
	} {
		s := base
		s.Extra = map[string]string{banned: "leak"}
		if err := s.Validate(); err == nil {
			t.Errorf("forbidden extra %q leaked past Validate()", banned)
		}
	}
}

func TestAuditSpan_EmitSwallowsExporterPanic(t *testing.T) {
	// Invariant #1 — observability failures must not change enforcement.
	// If the exporter panics, Emit swallows it. Callers never see it.
	s := AuditSpan{Tenant: "a", Agent: "b", Action: "c", Verdict: "ALLOW",
		ReasonCode: "policy.allow", Env: "prod"}
	s.Emit(panickyExporter{})
}

type panickyExporter struct{}

func (panickyExporter) Export(string, map[string]any) { panic("exporter down") }

func TestOTelSink_EmitBuildsSpanFromDecision(t *testing.T) {
	// Round-trip the sink adapter: Decision in → CapturedSpan out with
	// exactly the frozen attribute set.
	ex := &InMemorySpanExporter{}
	sink := NewOTelSink(ex, "demo", "svc-x", "prod")
	sink.Emit(Decision{
		Tenant: "demo", Action: "http_post", Verdict: "BLOCK",
		ReasonCode: "ifc.untrusted_to_sink", PolicyVersion: "42",
	})
	if len(ex.Spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(ex.Spans))
	}
	got := ex.Spans[0]
	if got.Name != "xtrom.enforcement.decide" {
		t.Errorf("wrong span name: %q", got.Name)
	}
	want := map[string]any{
		"xtrom.schema_version": "v1",
		"xtrom.tenant":         "demo",
		"xtrom.agent":          "svc-x",
		"xtrom.action":         "http_post",
		"xtrom.verdict":        "BLOCK",
		"xtrom.reason_code":    "ifc.untrusted_to_sink",
		"xtrom.policy_version": 42,
		"xtrom.env":            "prod",
	}
	if !reflect.DeepEqual(got.Attributes, want) {
		t.Errorf("attributes drift:\ngot  %v\nwant %v", got.Attributes, want)
	}
}

func TestOTelSink_NilExporterOptsOut(t *testing.T) {
	if NewOTelSink(nil, "a", "b", "prod") != nil {
		t.Error("nil exporter must return nil sink (opt-in gate)")
	}
}
