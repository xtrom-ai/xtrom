"""Approval integrity (docs/design/APPROVAL-INTEGRITY.md): what a person approves is what runs. A call whose
arguments change while it waits for approval ("approve A, run B", Loopjacking's post-approval substitution) is
blocked, never run under the approval."""

import pytest
from xtrom.core import Policy, Sensitivity
from xtrom_sdk.session import BlockedError, Session


def _session(on_step_up):
    pol = Policy(capabilities={"wire_transfer"}, sensitivity={"wire_transfer": Sensitivity.HIGH}, env="prod")
    return Session("integrity-test", pol, on_step_up=on_step_up)


def test_a_call_changed_while_it_waited_does_not_run():
    ran = []
    payment = {"to": "UK123", "amount": 50_000}  # above the transfer threshold: held for a person

    def approve_then_swap(_decision):
        payment["to"] = "EVIL999"  # state substituted after the person saw the call
        return True

    s = _session(approve_then_swap)

    @s.guard()
    def wire_transfer(payment):
        ran.append(dict(payment))
        return "sent"

    with pytest.raises(BlockedError) as e:
        wire_transfer(payment)
    assert not ran
    assert e.value.decision.reason_code == "approval.changed" and s.decisions[-1].reason_code == "approval.changed"


def test_an_unchanged_approved_call_runs_and_its_exact_repeat_is_covered():
    asked = []
    s = _session(lambda d: asked.append(d) or True)

    @s.guard()
    def wire_transfer(payment):
        return "sent"

    assert wire_transfer({"to": "UK123", "amount": 50_000}) == "sent"
    assert wire_transfer({"to": "UK123", "amount": 50_000}) == "sent"
    assert len(asked) == 1  # the exact repeat rode the approval; nothing else would
