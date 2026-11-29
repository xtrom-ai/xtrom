"""
Xtrom interface contracts — the stable ABI between the control plane, the data
plane, and the pluggable backends.

These are the load-bearing contracts. Every implementation (Python reference,
Rust production engine, first-party AWS/GCP/Azure/Vault brokers, and any
future third-party plug-ins) MUST honor them exactly. Anything that violates
these contracts violates the product invariants in ``docs/reference/PRODUCT.md``.

Three contracts:

- :mod:`~xtrom.interfaces.idp_broker` — the pluggable JIT identity broker.
  Every credential the data plane hands to an agent is minted through one of
  these. Zero standing secrets, TTL-bounded, revocable-or-short-lived.
- :mod:`~xtrom.interfaces.policy_engine` — the deterministic enforcement
  boundary. Given a signed policy bundle and a tool-call event, produces a
  verdict + a taint-state delta + a trace. Pure function of its inputs
  (invariant #1: determinism).
- :mod:`~xtrom.interfaces.corpus_sink` — the ITDR corpus + audit write path.
  Where enforcement decisions and identity events go so they can be replayed
  (invariant #3) and used to train the control-plane detection models
  (invariant #2 — models stay server-side, corpus is the training substrate).

These interfaces are intentionally small. New capabilities are added by
composing them, never by extending a single interface with more methods.
"""

from .corpus_sink import CorpusEvent, CorpusSink, CorpusSinkError
from .idp_broker import IdPBroker, IdPBrokerError, IssuedCredential
from .policy_engine import EnforcementDecision, PolicyEngine, PolicyEngineError, Verdict

__all__ = [
    "IdPBroker",
    "IdPBrokerError",
    "IssuedCredential",
    "PolicyEngine",
    "PolicyEngineError",
    "Verdict",
    "EnforcementDecision",
    "CorpusSink",
    "CorpusSinkError",
    "CorpusEvent",
]
