"""Contract tests for the WORM audit sinks.

These run against InMemoryWormAuditSink so CI never needs AWS. The exact
same tests will run against a LocalStack-backed S3WormAuditSink in a
gated integration suite (`ns-w2-worm-s3-it`, follow-up).
"""

from __future__ import annotations

from xtrom.interfaces import CorpusEvent, CorpusSinkError
from xtrom.sinks import InMemoryWormAuditSink, RetentionPolicy


def _ev(**over: object) -> CorpusEvent:
    d = dict(
        event_id="ev-000001",
        tenant="demo",
        actor="demo:svc-x",
        kind="decision",
        ts_iso="2026-09-27T12:00:00+00:00",
        policy_version=17,
        payload={"verdict": "BLOCK", "reason_code": "SCOPE_DENY"},
    )
    d.update(over)  # type: ignore[arg-type]
    return CorpusEvent(**d)  # type: ignore[arg-type]


def _sink() -> InMemoryWormAuditSink:
    return InMemoryWormAuditSink(retention=RetentionPolicy(days=2555))


def test_retention_rejects_zero_days() -> None:
    try:
        RetentionPolicy(days=0)
    except CorpusSinkError:
        return
    raise AssertionError("retention.days=0 must be refused")


def test_write_then_query_roundtrip() -> None:
    s = _sink()
    s.write(_ev())
    got = list(s.query("demo"))
    assert len(got) == 1
    assert got[0].event_id == "ev-000001"
    assert got[0].payload["verdict"] == "BLOCK"


def test_duplicate_write_is_idempotent_no_op() -> None:
    s = _sink()
    s.write(_ev())
    s.write(_ev())
    s.write(_ev())
    assert len(list(s.query("demo"))) == 1


def test_cross_tenant_query_isolation() -> None:
    s = _sink()
    s.write(_ev(event_id="ev-a", tenant="demo"))
    s.write(_ev(event_id="ev-b", tenant="beta"))
    got_a = [e.event_id for e in s.query("demo")]
    got_b = [e.event_id for e in s.query("beta")]
    assert got_a == ["ev-a"]
    assert got_b == ["ev-b"]


def test_unsafe_tenant_rejected() -> None:
    s = _sink()
    try:
        s.write(_ev(tenant="../demo"))
    except CorpusSinkError:
        return
    raise AssertionError("tenant traversal must be refused")


def test_bad_ts_iso_rejected() -> None:
    s = _sink()
    try:
        s.write(_ev(ts_iso="yesterday"))
    except CorpusSinkError:
        return
    raise AssertionError("non-ISO ts must be refused")


def test_query_kind_filter() -> None:
    s = _sink()
    s.write(_ev(event_id="ev-d1", kind="decision"))
    s.write(_ev(event_id="ev-i1", kind="identity"))
    only_decisions = [e.event_id for e in s.query("demo", kind="decision")]
    assert only_decisions == ["ev-d1"]


def test_retain_until_derived_from_event_ts() -> None:
    s = InMemoryWormAuditSink(retention=RetentionPolicy(days=7))
    s.write(_ev(ts_iso="2026-01-01T00:00:00+00:00"))
    # Reach into the deterministic index to assert the retain_until envelope.
    key = list(s._events.keys())[0]  # noqa: SLF001 — allowed in tests
    _, retain_until = s._events[key]
    assert retain_until.isoformat().startswith("2026-01-08")


def test_batch_partial_failure_reports_ids() -> None:
    s = _sink()
    events = [_ev(event_id="ev-good"), _ev(event_id="ev-bad", tenant="../evil")]
    try:
        s.write_batch(events)
    except CorpusSinkError as ex:
        assert "ev-bad" in str(ex)
        assert "ev-good" not in str(ex)
        return
    raise AssertionError("bad tenant must fail batch")
