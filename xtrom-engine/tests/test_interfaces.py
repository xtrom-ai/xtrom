"""Smoke tests for the interface contracts.

These aren't behavioral tests — the behavior is in the concrete implementations.
These verify:

1. The ABCs are importable.
2. Instantiating an abstract class raises ``TypeError`` (no accidental default).
3. A minimal concrete subclass that implements every abstract method can be
   instantiated (the contract is *complete* — no orphaned abstract methods).
4. The dataclasses are frozen (immutability guarantee — invariants #1 and #3).
"""

from __future__ import annotations

import unittest


class InterfaceSmokeTests(unittest.TestCase):
    def test_imports(self) -> None:
        from xtrom.interfaces import (
            CorpusSinkError,
            IdPBrokerError,
            PolicyEngineError,
            Verdict,
        )

        self.assertTrue(issubclass(IdPBrokerError, Exception))
        self.assertTrue(issubclass(PolicyEngineError, Exception))
        self.assertTrue(issubclass(CorpusSinkError, Exception))
        self.assertEqual(Verdict.ALLOW.value, "ALLOW")
        self.assertEqual(Verdict.STEP_UP.value, "STEP_UP")
        self.assertEqual(Verdict.BLOCK.value, "BLOCK")

    def test_abstract_cannot_instantiate(self) -> None:
        from xtrom.interfaces import CorpusSink, IdPBroker, PolicyEngine

        for cls in (IdPBroker, PolicyEngine, CorpusSink):
            with self.assertRaises(TypeError, msg=f"{cls.__name__} instantiated as abstract"):
                cls()  # type: ignore[abstract]

    def test_minimal_concrete_broker(self) -> None:
        from xtrom.interfaces import IdPBroker, IssuedCredential

        class InMem(IdPBroker):
            name = "inmem"

            def mint(self, identity: str, scope: str, ttl: int) -> IssuedCredential:
                return IssuedCredential(token="t", expires_at=1e12, metadata={})

            def revoke(self, credential: IssuedCredential) -> None:
                return None

        b = InMem()
        cred = b.mint("demo:svc", "read", 60)
        self.assertEqual(cred.token, "t")
        b.revoke(cred)  # idempotent no-op

    def test_minimal_concrete_engine(self) -> None:
        from xtrom.interfaces import EnforcementDecision, PolicyEngine, Verdict

        class DenyAll(PolicyEngine):
            def evaluate(self, policy_bundle, event, prior_taint_state=None):
                return EnforcementDecision(
                    verdict=Verdict.BLOCK,
                    reason_code="L4:scope",
                    reason_text="deny-all reference implementation",
                    policy_version=policy_bundle.get("version", 0),
                )

        e = DenyAll()
        d = e.evaluate({"version": 3}, {"action": "read_file"})
        self.assertEqual(d.verdict, Verdict.BLOCK)
        self.assertEqual(d.policy_version, 3)

    def test_minimal_concrete_sink(self) -> None:
        from xtrom.interfaces import CorpusEvent, CorpusSink

        class Bucket(CorpusSink):
            def __init__(self):
                self._data: dict[str, CorpusEvent] = {}

            def write(self, event: CorpusEvent) -> None:
                self._data[event.event_id] = event

            def write_batch(self, events):
                for e in events:
                    self.write(e)

            def query(self, tenant, *, kind=None, since_ts=None, until_ts=None, limit=100):
                for eid in sorted(self._data):
                    ev = self._data[eid]
                    if ev.tenant != tenant:
                        continue
                    if kind and ev.kind != kind:
                        continue
                    yield ev

        s = Bucket()
        s.write(CorpusEvent("e1", "demo", "svc-a", "decision", "2026-09-27T00:00:00Z", 1, {}))
        s.write(CorpusEvent("e2", "demo", "svc-a", "decision", "2026-09-27T00:00:01Z", 1, {}))
        s.write(CorpusEvent("e3", "other", "svc-b", "decision", "2026-09-27T00:00:02Z", 1, {}))
        results = list(s.query("demo"))
        self.assertEqual([e.event_id for e in results], ["e1", "e2"])
        # cross-tenant isolation
        self.assertEqual([e.event_id for e in s.query("other")], ["e3"])

    def test_dataclass_frozen(self) -> None:
        from dataclasses import FrozenInstanceError

        from xtrom.interfaces import CorpusEvent, EnforcementDecision, IssuedCredential, Verdict

        c = IssuedCredential(token="t", expires_at=0.0, metadata={})
        with self.assertRaises(FrozenInstanceError):
            c.token = "x"  # type: ignore[misc]
        d = EnforcementDecision(verdict=Verdict.ALLOW, reason_code="ok", reason_text="ok")
        with self.assertRaises(FrozenInstanceError):
            d.verdict = Verdict.BLOCK  # type: ignore[misc]
        e = CorpusEvent("id", "t", "a", "decision", "2026-09-27T00:00:00Z", 1)
        with self.assertRaises(FrozenInstanceError):
            e.tenant = "x"  # type: ignore[misc]
