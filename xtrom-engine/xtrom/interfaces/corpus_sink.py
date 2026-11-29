"""
CorpusSink — the ITDR corpus + audit write contract.

Where every enforcement decision, identity event, and ITDR detection goes
after the data plane produces it. Two consumers downstream:

1. **WORM audit trail** — customer-visible, replayable, tamper-evident.
   Powers the console Audit screen, SIEM export, and compliance evidence.
2. **Cross-fleet ITDR corpus** — the compounding moat. Every tenant's
   labeled events feed the control-plane detection models (invariant #2:
   ML stays server-side). Consent + tenancy boundaries are enforced by
   the control plane; the sink itself is content-agnostic.

Product invariants surfaced here:

- **Invariant #3 — Replayability.** Every written event MUST be sufficient
  to reproduce the original decision on a fresh engine given the same
  ``policy_bundle.version``. Sinks that drop fields, batch-lossy, or
  mutate event bodies violate this.
- **Append-only, monotonic.** The sink MUST NOT rewrite or delete a
  previously-accepted event (WORM). Backends that support retention
  (S3 Object Lock, DynamoDB TTL) are configured externally, never by
  the enforcement path.

Reference production implementation lives in ``xtrom_intel`` (corpus
side) and the control-plane audit handlers (WORM audit side). Both
conform to this interface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any


class CorpusSinkError(Exception):
    """Raised on unrecoverable sink failure.

    Callers (the gateway, the SDK) MUST NOT drop the event on this exception.
    Retry with backoff, then fall back to the DLQ (see gateway's
    ``webhook_retry`` and the DLQ hardening). Losing an event to an
    exception is an invariant-3 violation — the audit trail becomes
    incomplete and decisions become un-replayable.
    """


@dataclass(frozen=True)
class CorpusEvent:
    """A single event written to the corpus.

    The shape matches ``schemas/events/v1.json`` (published alongside the
    policy schema). Additive-only within v1; a new required field means v2.

    Attributes:
        event_id: Globally unique event id (UUIDv7 recommended for lexical-
            time-ordering). Duplicate ids MUST be idempotent no-ops in the
            sink — replays and retries are normal.
        tenant: The tenant that produced the event. Sinks MUST enforce
            tenant isolation on read (cross-tenant leak = Sev-1).
        actor: The agent identity that produced the event (e.g.
            ``"svc-claude-code"``).
        kind: A stable event-type discriminator: ``"decision"``,
            ``"identity"``, ``"grant"``, ``"detection"``, ``"audit"``.
        ts_iso: ISO-8601 UTC timestamp of event *arrival* at the sink.
            Informational — enforcement never reads this back.
        policy_version: The policy bundle version this event was produced
            under. Required for replay (invariant #3).
        payload: The event body. Schema depends on ``kind``; see
            ``schemas/events/v1.json`` for the discriminated union.
    """

    event_id: str
    tenant: str
    actor: str
    kind: str
    ts_iso: str
    policy_version: int
    payload: dict[str, Any] = field(default_factory=dict)


class CorpusSink(ABC):
    """Stable interface for corpus / audit sinks.

    Implementations MUST be idempotent on ``event_id``. Implementations MUST
    be append-only from the enforcement path (retention/expiry is a control-
    plane concern, not the sink's).
    """

    @abstractmethod
    def write(self, event: CorpusEvent) -> None:
        """Persist a single event.

        Args:
            event: The event to write. Sinks MUST accept the full payload
                without truncation. If the backend has a size limit, the
                sink MUST reject (raise :class:`CorpusSinkError`) rather
                than silently truncate — silent truncation makes decisions
                un-replayable.

        Raises:
            CorpusSinkError: Only on unrecoverable failure. Duplicate
            ``event_id`` is NOT a failure — it's a no-op.
        """

    @abstractmethod
    def write_batch(self, events: Iterable[CorpusEvent]) -> None:
        """Persist a batch of events atomically-per-event.

        The batch is not required to be atomic as a whole (network partition
        during a 100-event batch may persist 60 and error the rest). But
        every event that IS persisted MUST be fully persisted (no torn
        payloads). Callers retry the failed subset.

        Raises:
            CorpusSinkError: On any per-event failure; the exception message
            SHOULD identify which event ids failed so callers can retry
            precisely.
        """

    @abstractmethod
    def query(
        self,
        tenant: str,
        *,
        kind: str | None = None,
        since_ts: str | None = None,
        until_ts: str | None = None,
        limit: int = 100,
    ) -> Iterable[CorpusEvent]:
        """Read events back (for replay + audit-view + corpus training).

        Tenant scoping is REQUIRED — the ``tenant`` argument is not
        optional. A sink implementation that returns cross-tenant events is
        a Sev-1 bug (cross-tenant isolation is one of the hardening surfaces
        in SECURITY.md).

        Args:
            tenant: The tenant scope. Non-negotiable.
            kind: Optional event-kind filter.
            since_ts, until_ts: Optional ISO-8601 UTC bounds.
            limit: Max events to return.

        Yields:
            :class:`CorpusEvent` — in stable, engine-defined order (typically
            ``event_id`` ascending). Order MUST be deterministic across
            repeat queries for replay to work.
        """
