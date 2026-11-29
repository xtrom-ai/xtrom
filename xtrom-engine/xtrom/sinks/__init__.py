"""
WORM audit sink backed by S3 Object Lock (Compliance mode).

Implements :class:`xtrom.interfaces.CorpusSink` for the customer-visible audit
trail. The key property: once an event lands in S3, **no principal — including
the AWS root account — can delete or overwrite it** until the retention
envelope elapses. That is what "WORM" (write-once-read-many) actually means,
and it is why we choose Object Lock Compliance mode over Governance mode.

Design notes
------------

* **Object key layout** — ``{prefix}/tenant={tenant}/kind={kind}/dt={YYYY-MM-DD}/{event_id}.json``
  Predictable prefixes give us cheap tenant-scoped ``list_objects_v2`` for
  :meth:`query` without needing an index. Date partitioning caps the width
  of a hot prefix (~86k events/day at 1 Hz is well under S3 request limits).

* **Retention envelope** — every write attaches an ``x-amz-object-lock-*``
  header carrying an absolute ``retain_until`` timestamp derived from the
  tenant's configured retention (e.g. 7 years for financial compliance).
  Sinks NEVER read wall-clock time on the write path other than to compute
  this envelope from a caller-supplied ``event.ts_iso``. Invariant #1
  survives because the sink is not on the enforcement path — the engine
  emits events; the sink persists them out-of-band.

* **Idempotence** — S3 puts with the same key are naturally idempotent
  provided the caller does not provide an ``If-None-Match: *`` header
  (which we do, guarded by an ``existing_key`` catch — see :meth:`_put`).
  Duplicate ``event_id`` is a no-op, not a failure.

* **Cross-tenant isolation** — :meth:`query` refuses to fabricate its own
  prefix; the ``tenant`` argument is required and injected verbatim.
  Attempts to smuggle ``../`` are rejected by :func:`_safe_component`.

* **Test double** — for unit tests we ship
  :class:`InMemoryWormAuditSink` which enforces the same append-only,
  retention-envelope, and tenant-scoping guarantees the S3 backend gives
  us. CI runs this against the same contract tests as the real backend.

* **boto3 is imported lazily** — importing this module without ``boto3``
  installed must not blow up (local dev, doc build). Only :meth:`__init__`
  of :class:`S3WormAuditSink` requires it.

References
----------
* AWS: `S3 Object Lock` (docs/awsdoc/latest/userguide/object-lock.html)
* Xtrom: `CorpusSink` ABC — invariant #3 (replayability), append-only.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from xtrom.interfaces import CorpusEvent, CorpusSink, CorpusSinkError


_SAFE_COMPONENT = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _safe_component(name: str, field: str) -> str:
    """Refuse S3-key components that would escape the tenant scope.

    Anything not matching a strict kebab-case lowercase pattern is rejected
    at the sink boundary. Cross-tenant leakage via ``../`` or Unicode
    lookalikes is a Sev-1 class of bug; we make it un-representable.
    """
    if not _SAFE_COMPONENT.match(name):
        raise CorpusSinkError(f"unsafe {field}: {name!r}")
    return name


@dataclass(frozen=True)
class RetentionPolicy:
    """How long a WORM event must be retained.

    ``days`` is the default (region-agnostic) minimum retention. Per-region
    overrides land in :attr:`per_region_days` — for example ``{"eu-west-1":
    2555}`` to satisfy a 7-year EU financial-services retention when a
    tenant residency-pins its bucket to Ireland while the account default
    is shorter.

    Zero and negatives are refused for both the default and any override —
    a WORM sink with no retention is a lie.
    """
    days: int
    per_region_days: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.days <= 0 or self.days > 36_500:
            raise CorpusSinkError("retention.days must be in (0, 36500]")
        for region, d in self.per_region_days.items():
            if not isinstance(region, str) or not region:
                raise CorpusSinkError(f"per_region_days key {region!r} must be non-empty str")
            if not isinstance(d, int) or d <= 0 or d > 36_500:
                raise CorpusSinkError(
                    f"per_region_days[{region!r}] must be int in (0, 36500]"
                )

    def days_for(self, region: str | None) -> int:
        if region and region in self.per_region_days:
            return self.per_region_days[region]
        return self.days

    def retain_until(self, now_utc: datetime, region: str | None = None) -> datetime:
        return now_utc + timedelta(days=self.days_for(region))


def _key_for(prefix: str, event: CorpusEvent) -> str:
    tenant = _safe_component(event.tenant, "tenant")
    kind = _safe_component(event.kind, "kind")
    date = event.ts_iso[:10]  # YYYY-MM-DD — validated below
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        raise CorpusSinkError(f"ts_iso lacks YYYY-MM-DD prefix: {event.ts_iso!r}")
    eid = _safe_component(event.event_id.lower(), "event_id")
    return f"{prefix.rstrip('/')}/tenant={tenant}/kind={kind}/dt={date}/{eid}.json"


def _serialize(event: CorpusEvent) -> bytes:
    body = {
        "event_id": event.event_id,
        "tenant": event.tenant,
        "actor": event.actor,
        "kind": event.kind,
        "ts_iso": event.ts_iso,
        "policy_version": event.policy_version,
        "payload": event.payload,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _deserialize(blob: bytes) -> CorpusEvent:
    obj = json.loads(blob.decode())
    return CorpusEvent(
        event_id=obj["event_id"],
        tenant=obj["tenant"],
        actor=obj["actor"],
        kind=obj["kind"],
        ts_iso=obj["ts_iso"],
        policy_version=int(obj["policy_version"]),
        payload=obj.get("payload", {}),
    )


# ── in-memory reference (test double + contract fixture) ─────────────────
@dataclass
class InMemoryWormAuditSink(CorpusSink):
    """In-memory WORM sink. Same invariants as the S3 backend.

    Used in CI and for anything that shouldn't require AWS credentials
    (docs build). ``region`` is honoured for retention
    override, exactly as in the S3 backend.
    """
    retention: RetentionPolicy
    region: str | None = None
    _events: dict[str, tuple[bytes, datetime]] = field(default_factory=dict)

    def write(self, event: CorpusEvent) -> None:
        key = _key_for("mem", event)
        if key in self._events:
            return  # idempotent duplicate — no-op.
        try:
            now = datetime.fromisoformat(event.ts_iso.replace("Z", "+00:00"))
        except ValueError as ex:
            raise CorpusSinkError(f"bad ts_iso: {event.ts_iso!r}") from ex
        retain_until = self.retention.retain_until(
            now.astimezone(timezone.utc), region=self.region,
        )
        self._events[key] = (_serialize(event), retain_until)

    def write_batch(self, events: Iterable[CorpusEvent]) -> None:
        failed: list[str] = []
        for e in events:
            try:
                self.write(e)
            except CorpusSinkError:
                failed.append(e.event_id)
        if failed:
            raise CorpusSinkError(f"failed event_ids: {failed}")

    def query(
        self,
        tenant: str,
        *,
        kind: str | None = None,
        since_ts: str | None = None,
        until_ts: str | None = None,
        limit: int = 100,
    ) -> Iterable[CorpusEvent]:
        tenant = _safe_component(tenant, "tenant")
        needle_prefix = f"mem/tenant={tenant}/"
        out: list[CorpusEvent] = []
        for key, (blob, _ru) in sorted(self._events.items()):
            if not key.startswith(needle_prefix):
                continue
            ev = _deserialize(blob)
            if kind and ev.kind != kind:
                continue
            if since_ts and ev.ts_iso < since_ts:
                continue
            if until_ts and ev.ts_iso >= until_ts:
                continue
            out.append(ev)
            if len(out) >= max(1, int(limit)):
                break
        return out

# ── S3 Object Lock backend ───────────────────────────────────────────────
@dataclass
class S3WormAuditSink(CorpusSink):
    """Real backend. boto3 is imported inside ``__init__`` to keep the
    module import-safe without AWS deps installed.

    The bucket MUST be created with Object Lock enabled (S3 refuses to
    enable it after bucket creation — this is a hard requirement from AWS).
    Create it with your infrastructure tooling: a bucket with Object Lock
    enabled (and a default retention) is all this sink needs.

    Multi-region residency
    ----------------------

    A single Xtrom deployment may operate audit buckets in multiple AWS
    regions to satisfy tenant data-residency requirements (EU tenants pin
    to ``eu-west-1``, APAC to ``ap-southeast-2``, etc.). ``region`` is
    *informational metadata* on this sink — it does not change the AWS
    endpoint (that's the boto3 client's job) but it drives the retention
    envelope via :meth:`RetentionPolicy.days_for`. This lets one policy
    object encode "7 years in EU, 3 years in US" without a second sink
    subclass.
    """
    bucket: str
    prefix: str
    retention: RetentionPolicy
    #: AWS region the bucket lives in. Used only to select a retention
    #: override — the boto3 client is responsible for endpoint routing.
    region: str | None = None
    _client: Any = None

    def __post_init__(self) -> None:
        if self._client is None:
            try:
                import boto3  # noqa: PLC0415 — lazy import is deliberate
            except ImportError as ex:
                raise CorpusSinkError("boto3 required for S3WormAuditSink") from ex
            self._client = boto3.client("s3")
        if not self.bucket:
            raise CorpusSinkError("bucket required")
        _safe_component(self.prefix.strip("/").split("/")[0], "prefix root")
        if self.region is not None:
            # Region strings are AWS-controlled — allow the usual shape.
            if not re.match(r"^[a-z]{2}-[a-z]+-\d$", self.region):
                raise CorpusSinkError(f"invalid AWS region: {self.region!r}")

    def write(self, event: CorpusEvent) -> None:
        key = _key_for(self.prefix, event)
        try:
            now = datetime.fromisoformat(event.ts_iso.replace("Z", "+00:00"))
        except ValueError as ex:
            raise CorpusSinkError(f"bad ts_iso: {event.ts_iso!r}") from ex
        retain_until = self.retention.retain_until(
            now.astimezone(timezone.utc), region=self.region,
        )
        try:
            self._client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=_serialize(event),
                ContentType="application/json",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
                IfNoneMatch="*",  # idempotent — duplicate event_id becomes a no-op
            )
        except self._client.exceptions.ClientError as ex:  # pragma: no cover
            code = getattr(ex, "response", {}).get("Error", {}).get("Code", "")
            if code in {"PreconditionFailed", "412"}:
                return  # duplicate — invariant preserved
            raise CorpusSinkError(f"put_object failed: {code}") from ex

    def write_batch(self, events: Iterable[CorpusEvent]) -> None:
        failed: list[str] = []
        for e in events:
            try:
                self.write(e)
            except CorpusSinkError:
                failed.append(e.event_id)
        if failed:
            raise CorpusSinkError(f"failed event_ids: {failed}")

    def query(
        self,
        tenant: str,
        *,
        kind: str | None = None,
        since_ts: str | None = None,
        until_ts: str | None = None,
        limit: int = 100,
    ) -> Iterable[CorpusEvent]:
        tenant = _safe_component(tenant, "tenant")
        listing_prefix = f"{self.prefix.rstrip('/')}/tenant={tenant}/"
        if kind is not None:
            listing_prefix += f"kind={_safe_component(kind, 'kind')}/"
        out: list[CorpusEvent] = []
        paginator = self._client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=listing_prefix):
            for obj in page.get("Contents", []) or []:
                blob = self._client.get_object(Bucket=self.bucket, Key=obj["Key"])["Body"].read()
                ev = _deserialize(blob)
                if since_ts and ev.ts_iso < since_ts:
                    continue
                if until_ts and ev.ts_iso >= until_ts:
                    continue
                out.append(ev)
                if len(out) >= max(1, int(limit)):
                    return out
        return out


__all__ = [
    "InMemoryWormAuditSink",
    "RetentionPolicy",
    "S3WormAuditSink",
]
