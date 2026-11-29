"""
PolicyEngine — the deterministic enforcement contract.

This is the load-bearing invariant of the whole product: given the same
inputs, any conforming implementation MUST produce byte-identical outputs.
The Python reference implementation (``xtrom.core.Engine``) and the Rust
production engine (``xtrom-engine-rs``) both implement this contract and are
tested against each other via 10k-run differential fuzz on every PR
(see ``scripts/check_invariants.py``).

Product invariants surfaced here (from ``docs/reference/PRODUCT.md``):

- **Invariant #1 — Determinism.** ``evaluate()`` is a pure function of
  ``(policy_bundle, event, prior_taint_state)``. No wall-clock reads. No
  network calls. No non-deterministic map iteration. No ML.
- **Invariant #3 — Replayability.** The returned decision, together with
  the input triple and the ``policy_bundle.version``, is enough to reproduce
  the verdict on any conforming engine at any point in the future.

Silent-allow fallbacks are forbidden. If the engine cannot decide, it MUST
return ``Verdict.BLOCK`` with a ``reason_code`` explaining why (fail-closed).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class PolicyEngineError(Exception):
    """Raised for irrecoverable engine errors.

    Note: callers MUST NOT catch this and substitute a default verdict. The
    engine's own ``authorize()`` fail-closed wrapper catches unhandled
    exceptions internally and emits a ``L0:fail-closed`` BLOCK decision.
    Reaching this exception at the caller means the engine itself
    (initialization, bundle-verification) failed — the safe response is to
    refuse traffic entirely, not to fall back to a permissive default.
    """


class Verdict(str, Enum):
    """The three possible outcomes of enforcement.

    ``ALLOW`` and ``BLOCK`` are terminal. ``STEP_UP`` hands the decision to
    the human-approvals queue with a tenant-configured SLA; silence past the
    SLA is a ``BLOCK``, never an ``ALLOW`` (fail-closed).
    """

    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class EnforcementDecision:
    """The output of :meth:`PolicyEngine.evaluate`.

    All fields are populated; there are no "optional / may be None" fields
    in the successful path. This is what gets written to the WORM audit
    (invariant #3: replayability).
    """

    verdict: Verdict
    #: A stable, engine-versioned code like ``"L4:scope"`` or ``"L3:taint"``.
    #: Consumers (console, SIEM, alerting) MUST treat this as the canonical
    #: machine-readable reason. Human-readable ``reason_text`` is for UI only.
    reason_code: str
    reason_text: str
    #: Structured trace of which rules fired, which taint labels contributed,
    #: which capabilities were checked. Populates the console decision-detail
    #: view and is the replay input for the ITDR corpus (invariant #3).
    trace: dict[str, Any] = field(default_factory=dict)
    #: The policy bundle version that produced this decision. A future replay
    #: against the same bundle version MUST reproduce the same verdict.
    policy_version: int = 0


class PolicyEngine(ABC):
    """Stable interface for enforcement engines.

    Implementations MUST honor the three invariants above. Implementations
    MAY cache signed policy bundles internally; the cache MUST fail-closed
    past a configured max-staleness (see ``XTROM_POLICY_MAX_STALE_SECONDS``).
    """

    @abstractmethod
    def evaluate(
        self,
        policy_bundle: dict[str, Any],
        event: dict[str, Any],
        prior_taint_state: dict[str, Any] | None = None,
    ) -> EnforcementDecision:
        """Adjudicate a single tool-call event.

        Args:
            policy_bundle: A validated, signed bundle conforming to
                :file:`schemas/policy/bundle.json`. Callers are responsible for
                verifying the signature envelope before passing in;
                ``evaluate()`` MAY re-verify defensively but MUST NOT accept
                an unsigned bundle.
            event: A tool-call event: action name, argument values (with
                their taint labels), agent identity, tenant, arriving-clock
                (informational; NEVER used in the decision).
            prior_taint_state: The engine's view of prior taint propagation
                for the calling agent's session. ``None`` on first call.

        Returns:
            :class:`EnforcementDecision`.

        Contract:
            - Pure function of arguments. No I/O, no clocks, no randomness.
            - On any internal error, returns ``Verdict.BLOCK`` with
              ``reason_code == "L0:fail-closed"``. NEVER raises for
              enforcement-path errors — raises only for setup/configuration
              errors (invalid bundle schema, missing signature, etc.).
            - Output is byte-identical across conforming implementations for
              identical inputs (differential-fuzz guarantee).
        """
