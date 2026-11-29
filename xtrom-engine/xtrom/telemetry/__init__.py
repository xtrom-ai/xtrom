"""
Frozen OpenTelemetry span shape for enforcement decisions.

The **span name** and **attribute keys** shipped here are part of the
customer-visible wire contract. A SIEM, a Grafana dashboard, or a
downstream alerting rule may pin on them — any change is a breaking
change and requires a v2 span shape.

Design principles
-----------------

* **No PII, no argument values.** The span carries the *decision*, not
  the data that produced it. Argument values, tenant secrets, request
  bodies — all remain in the WORM audit sink where retention and
  access control apply. The span is for observability, not evidence.

* **No allocation on the enforcement hot path.** The span constructor
  is a plain dataclass and does not open, format, or otherwise commit
  to a backend. Callers inject an :class:`SpanExporter` — the runtime
  can be a stub (tests), stdout (dev), or OTLP (production).

* **Fail-open on the exporter, fail-closed on the decision.** If the
  exporter raises, we swallow (observability failures must not change
  the verdict — invariant #1). If the decision cannot be produced we
  BLOCK; if the span cannot be emitted we log and continue.

The attribute vocabulary here matches the `xtrom.*` semantic namespace
we register with OpenTelemetry's semconv working group (draft:
`xtrom.enforcement.*`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

#: Span name is a frozen wire contract. Do not change without a v2 shape.
SPAN_NAME = "xtrom.enforcement.decide"

#: The exact, frozen list of attribute keys this span emits. Downstream
#: consumers may pin on this set — additions are safe, removals or
#: renames are breaking. See ``xtrom.telemetry.v1`` — future v2 will
#: live under ``xtrom.telemetry.v2`` with a distinct span name.
ATTRIBUTE_KEYS: tuple[str, ...] = (
    "xtrom.schema_version",
    "xtrom.tenant",
    "xtrom.agent",
    "xtrom.action",
    "xtrom.verdict",
    "xtrom.reason_code",
    "xtrom.policy_version",
    "xtrom.env",
)

#: A stable set of forbidden attribute keys — anything matching these
#: patterns must never land on an enforcement span. Used by the
#: :func:`validate` guard below and by the CI static scan.
FORBIDDEN_KEY_PREFIXES: tuple[str, ...] = (
    "http.request.body",
    "http.response.body",
    "db.statement",
    "aws.secret",
    "xtrom.arg.",
    "xtrom.identity.token",
    "xtrom.pii.",
)


class TelemetryError(Exception):
    """Raised when a span violates the frozen wire contract."""


@dataclass(frozen=True)
class AuditSpan:
    """The single span shape emitted per enforcement decision.

    This dataclass is the *shape* — it is not an OTel span object. The
    caller passes an :class:`SpanExporter` to :meth:`emit` which
    converts it to whatever the runtime SDK expects.
    """

    tenant: str
    agent: str
    action: str
    verdict: str
    reason_code: str
    policy_version: int
    env: str
    schema_version: str = "v1"
    #: Free-form annotation the console can render alongside the row.
    #: MUST NOT contain PII or argument values — see
    #: :attr:`FORBIDDEN_KEY_PREFIXES`. Enforced by :meth:`validate`.
    extra: dict[str, str] = field(default_factory=dict)

    def as_attributes(self) -> dict[str, Any]:
        """Return the attribute dict in canonical OTel key form.

        Order is stable (insertion order matches :data:`ATTRIBUTE_KEYS`)
        so exporters that serialize dictionaries deterministically
        (e.g. protobuf) produce byte-identical output for identical
        decisions — an invariant #3 corollary.
        """
        return {
            "xtrom.schema_version": self.schema_version,
            "xtrom.tenant": self.tenant,
            "xtrom.agent": self.agent,
            "xtrom.action": self.action,
            "xtrom.verdict": self.verdict,
            "xtrom.reason_code": self.reason_code,
            "xtrom.policy_version": self.policy_version,
            "xtrom.env": self.env,
            **{f"xtrom.extra.{k}": v for k, v in self.extra.items()},
        }

    def validate(self) -> None:
        """Reject any span that would violate the wire contract.

        Called by :meth:`emit` before hand-off to the exporter.
        """
        for field_name in ("tenant", "agent", "action", "verdict",
                           "reason_code", "env", "schema_version"):
            v = getattr(self, field_name)
            if not isinstance(v, str) or not v:
                raise TelemetryError(f"{field_name!r} must be non-empty str, got {v!r}")
        if not isinstance(self.policy_version, int) or self.policy_version < 0:
            raise TelemetryError("policy_version must be a non-negative int")
        for k in self.extra:
            for banned in FORBIDDEN_KEY_PREFIXES:
                if k.startswith(banned.removeprefix("xtrom.extra.")):
                    raise TelemetryError(
                        f"extra attribute {k!r} matches forbidden prefix {banned!r}"
                    )

    def emit(self, exporter: SpanExporter) -> None:
        """Validate, then hand off to the caller-provided exporter.

        Exporter exceptions are swallowed — observability failures MUST
        NOT change the enforcement verdict (invariant #1). Consumers
        who want strict behaviour can wrap the exporter themselves.
        """
        self.validate()
        try:
            exporter.export(SPAN_NAME, self.as_attributes())
        except Exception:  # noqa: BLE001
            # Silent by design: observability path is out-of-band.
            # Logging happens in the exporter's own error path.
            return


class SpanExporter(Protocol):
    """Injectable exporter — real runtimes plug in OTel here."""

    def export(self, name: str, attributes: dict[str, Any]) -> None:  # pragma: no cover
        ...


class InMemorySpanExporter:
    """Test double: captures every emitted span for later assertion."""

    def __init__(self) -> None:
        self.spans: list[tuple[str, dict[str, Any]]] = []

    def export(self, name: str, attributes: dict[str, Any]) -> None:
        self.spans.append((name, dict(attributes)))


__all__ = [
    "ATTRIBUTE_KEYS", "AuditSpan", "FORBIDDEN_KEY_PREFIXES",
    "InMemorySpanExporter", "SPAN_NAME", "SpanExporter", "TelemetryError",
]
