"""Multi-region retention overrides on WORM sinks."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from xtrom.interfaces import CorpusEvent, CorpusSinkError  # noqa: E402
from xtrom.sinks import InMemoryWormAuditSink, RetentionPolicy  # noqa: E402


def _event(tenant="demo", eid="e1"):
    return CorpusEvent(
        event_id=eid,
        tenant=tenant,
        kind="decision",
        ts_iso="2026-10-18T12:00:00+00:00",
        actor="svc-x",
        policy_version=1,
        payload={"verdict": "ALLOW"},
    )


class TestRetentionMultiRegion(unittest.TestCase):
    def test_default_used_when_region_omitted(self):
        r = RetentionPolicy(days=30)
        self.assertEqual(r.days_for(None), 30)
        self.assertEqual(r.days_for("us-east-1"), 30)

    def test_override_wins_for_matching_region(self):
        r = RetentionPolicy(days=30, per_region_days={"eu-west-1": 2555})
        self.assertEqual(r.days_for("eu-west-1"), 2555)
        self.assertEqual(r.days_for("us-east-1"), 30)

    def test_negative_override_rejected(self):
        with self.assertRaises(CorpusSinkError):
            RetentionPolicy(days=30, per_region_days={"eu-west-1": 0})
        with self.assertRaises(CorpusSinkError):
            RetentionPolicy(days=30, per_region_days={"eu-west-1": -1})

    def test_retain_until_uses_region_override(self):
        r = RetentionPolicy(days=30, per_region_days={"eu-west-1": 2555})
        now = datetime(2026, 10, 18, tzinfo=UTC)
        self.assertEqual(r.retain_until(now, region="eu-west-1"), now + timedelta(days=2555))
        self.assertEqual(r.retain_until(now, region="us-east-1"), now + timedelta(days=30))

    def test_in_memory_sink_honours_region_override(self):
        sink = InMemoryWormAuditSink(
            retention=RetentionPolicy(days=30, per_region_days={"eu-west-1": 2555}),
            region="eu-west-1",
        )
        sink.write(_event())
        ((_body, retain_until),) = sink._events.values()  # noqa: SLF001
        self.assertEqual(
            retain_until,
            datetime(2026, 10, 18, 12, 0, tzinfo=UTC) + timedelta(days=2555),
        )

    def test_invalid_region_rejected_by_s3_sink(self):
        # We can't build the real S3 client here, but the region validator
        # runs in __post_init__ before boto3 is consulted when _client is
        # already injected. Injecting a stub keeps this unit-test-safe.
        from xtrom.sinks import S3WormAuditSink  # noqa: PLC0415

        class _Stub:
            class exceptions:
                class ClientError(Exception):
                    pass

        with self.assertRaises(CorpusSinkError):
            S3WormAuditSink(
                bucket="b",
                prefix="worm",
                retention=RetentionPolicy(days=30),
                region="not-a-region",
                _client=_Stub(),
            )
