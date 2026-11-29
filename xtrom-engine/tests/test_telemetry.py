"""Telemetry — frozen span shape tests. Runs on every push."""

from __future__ import annotations

import unittest

from xtrom.telemetry import (  # noqa: E402
    ATTRIBUTE_KEYS,
    FORBIDDEN_KEY_PREFIXES,
    SPAN_NAME,
    AuditSpan,
    InMemorySpanExporter,
    TelemetryError,
)


class TestSpanShapeFrozen(unittest.TestCase):
    def test_span_name_is_frozen(self):
        # Do not change this literal. If you must, ship a v2 span shape.
        self.assertEqual(SPAN_NAME, "xtrom.enforcement.decide")

    def test_attribute_keys_frozen(self):
        expected = (
            "xtrom.schema_version",
            "xtrom.tenant",
            "xtrom.agent",
            "xtrom.action",
            "xtrom.verdict",
            "xtrom.reason_code",
            "xtrom.policy_version",
            "xtrom.env",
        )
        self.assertEqual(ATTRIBUTE_KEYS, expected)

    def test_as_attributes_stable_ordering(self):
        s = AuditSpan(
            tenant="demo",
            agent="svc",
            action="http_post",
            verdict="ALLOW",
            reason_code="ALLOW_WITHIN_POLICY",
            policy_version=1,
            env="prod",
        )
        attrs = list(s.as_attributes().keys())
        self.assertEqual(attrs[:8], list(ATTRIBUTE_KEYS))

    def test_forbidden_keys_rejected(self):
        for banned in FORBIDDEN_KEY_PREFIXES:
            leaf = banned.removeprefix("xtrom.extra.")
            with self.assertRaises(TelemetryError, msg=leaf):
                AuditSpan(
                    tenant="a",
                    agent="b",
                    action="c",
                    verdict="ALLOW",
                    reason_code="r",
                    policy_version=1,
                    env="prod",
                    extra={leaf + "field": "leak"},
                ).validate()

    def test_empty_field_rejected(self):
        s = AuditSpan(
            tenant="",
            agent="b",
            action="c",
            verdict="ALLOW",
            reason_code="r",
            policy_version=1,
            env="prod",
        )
        with self.assertRaises(TelemetryError):
            s.validate()

    def test_negative_policy_version_rejected(self):
        s = AuditSpan(
            tenant="a",
            agent="b",
            action="c",
            verdict="ALLOW",
            reason_code="r",
            policy_version=-1,
            env="prod",
        )
        with self.assertRaises(TelemetryError):
            s.validate()

    def test_emit_to_in_memory_exporter(self):
        exp = InMemorySpanExporter()
        AuditSpan(
            tenant="demo",
            agent="svc-claude-code",
            action="http_post",
            verdict="ALLOW",
            reason_code="ALLOW_WITHIN_POLICY",
            policy_version=7,
            env="prod",
        ).emit(exp)
        self.assertEqual(len(exp.spans), 1)
        name, attrs = exp.spans[0]
        self.assertEqual(name, SPAN_NAME)
        self.assertEqual(attrs["xtrom.tenant"], "demo")
        self.assertEqual(attrs["xtrom.verdict"], "ALLOW")
        self.assertEqual(attrs["xtrom.policy_version"], 7)

    def test_exporter_exception_swallowed(self):
        class BoomExporter:
            def export(self, name, attributes):
                raise RuntimeError("simulated backend failure")

        # Must not raise — observability failure cannot change the verdict.
        AuditSpan(
            tenant="a",
            agent="b",
            action="c",
            verdict="ALLOW",
            reason_code="r",
            policy_version=1,
            env="prod",
        ).emit(BoomExporter())

    def test_two_identical_spans_produce_byte_identical_attrs(self):
        s = AuditSpan(
            tenant="demo",
            agent="svc",
            action="http_post",
            verdict="STEP_UP",
            reason_code="DESTRUCTIVE_STEPUP",
            policy_version=3,
            env="prod",
        )
        import json

        a = json.dumps(s.as_attributes(), sort_keys=False).encode()
        b = json.dumps(s.as_attributes(), sort_keys=False).encode()
        self.assertEqual(a, b)
