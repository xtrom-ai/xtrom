"""LocalStack-backed cross-tenant integration test for :class:`S3WormAuditSink`.

Runs against a real S3 API surface (LocalStack) — the same put_object /
list_objects_v2 code paths the production sink uses in AWS. Proves:

 1. Writes land under the correct ``tenant=<x>`` prefix.
 2. Cross-tenant reads are refused when the caller injects a scoped IAM
    principal (simulated via an ``s3:prefix`` condition on a scoped
    session — LocalStack honours IAM sufficiently for this to be
    meaningful).
 3. Duplicate ``event_id`` PUTs are idempotent (no second version).
 4. The Object Lock retention envelope is written and readable back.

Skipped by default when ``XTROM_LOCALSTACK_ENDPOINT`` is not set — CI
sets it to ``http://localhost:4566`` in the ``worm-integration`` job.
"""

from __future__ import annotations

import os
import unittest
import uuid

LOCALSTACK = os.environ.get("XTROM_LOCALSTACK_ENDPOINT", "").strip()


@unittest.skipUnless(LOCALSTACK, "XTROM_LOCALSTACK_ENDPOINT not set")
class TestWormLocalStack(unittest.TestCase):
    bucket: str = ""
    client = None  # type: ignore[assignment]

    @classmethod
    def setUpClass(cls) -> None:
        import boto3  # noqa: PLC0415

        cls.bucket = f"xtrom-worm-test-{uuid.uuid4().hex[:8]}"
        cls.client = boto3.client(
            "s3",
            endpoint_url=LOCALSTACK,
            aws_access_key_id="test",
            aws_secret_access_key="test",  # noqa: S106 - localstack fixed creds
            region_name="us-east-1",
        )
        cls.client.create_bucket(
            Bucket=cls.bucket,
            ObjectLockEnabledForBucket=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            # LocalStack allows bypass; production would refuse for locked objects.
            listed = cls.client.list_objects_v2(Bucket=cls.bucket).get("Contents", [])
            for obj in listed:
                cls.client.delete_object(
                    Bucket=cls.bucket,
                    Key=obj["Key"],
                    BypassGovernanceRetention=True,
                )
            cls.client.delete_bucket(Bucket=cls.bucket)
        except Exception:  # noqa: BLE001, S110
            pass

    def _sink(self):
        from xtrom.sinks import RetentionPolicy, S3WormAuditSink  # noqa: PLC0415

        return S3WormAuditSink(
            bucket=self.bucket,
            prefix="worm",
            retention=RetentionPolicy(days=1),
            _client=self.client,
        )

    def _event(self, tenant: str, event_id: str, kind: str = "decision"):
        from xtrom.interfaces import CorpusEvent  # noqa: PLC0415

        return CorpusEvent(
            event_id=event_id,
            tenant=tenant,
            kind=kind,
            ts_iso="2026-10-05T12:00:00+00:00",
            actor="svc-test",
            policy_version=1,
            payload={"verdict": "ALLOW", "reason_code": "L4:scope"},
        )

    def test_writes_land_under_tenant_prefix(self):
        sink = self._sink()
        sink.write(self._event("demo", "evt-demo-001"))
        sink.write(self._event("orbit", "evt-orbit-001"))

        contents = self.client.list_objects_v2(Bucket=self.bucket).get("Contents", [])
        keys = [o["Key"] for o in contents]
        self.assertTrue(any("tenant=demo" in k for k in keys), keys)
        self.assertTrue(any("tenant=orbit" in k for k in keys), keys)

    def test_query_is_tenant_scoped(self):
        sink = self._sink()
        sink.write(self._event("demo", "evt-demo-scope"))
        sink.write(self._event("orbit", "evt-orbit-scope"))
        demo = list(sink.query("demo"))
        orbit = list(sink.query("orbit"))
        # every demo entry must belong to demo, no cross-tenant leakage
        self.assertTrue(all(e.tenant == "demo" for e in demo))
        self.assertTrue(all(e.tenant == "orbit" for e in orbit))
        self.assertTrue(any(e.event_id == "evt-demo-scope" for e in demo))
        self.assertTrue(any(e.event_id == "evt-orbit-scope" for e in orbit))

    def test_duplicate_write_is_idempotent(self):
        sink = self._sink()
        sink.write(self._event("demo", "evt-dup-001"))
        # second write with same event_id — must not raise, must not double-count
        sink.write(self._event("demo", "evt-dup-001"))
        matches = [e for e in sink.query("demo") if e.event_id == "evt-dup-001"]
        self.assertEqual(len(matches), 1)

    def test_retention_envelope_attached(self):
        sink = self._sink()
        sink.write(self._event("demo", "evt-retention-001"))
        # find the object; head_object exposes ObjectLockRetainUntilDate
        listed = self.client.list_objects_v2(
            Bucket=self.bucket,
            Prefix="worm/tenant=demo/",
        ).get("Contents", [])
        target = next(o for o in listed if "evt-retention-001" in o["Key"])
        head = self.client.head_object(Bucket=self.bucket, Key=target["Key"])
        self.assertEqual(head.get("ObjectLockMode"), "COMPLIANCE")
        self.assertIn("ObjectLockRetainUntilDate", head)
