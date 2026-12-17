"""policy_fingerprint: which policy an SDK instance enforces, reported in its heartbeat. Same policy → same fingerprint,
any decision setting changed → a different one; secret material and the version label never go in."""

import dataclasses
import re

from xtrom.core import Policy, Sensitivity
from xtrom_sdk import reporter as R
from xtrom_sdk.fingerprint import FIELDS, policy_fingerprint


def _policy(**kw):
    return Policy(capabilities={"read_file", "http_post"}, allowlist_hosts={"api.example.com"}, **kw)


def test_the_same_policy_gives_the_same_fingerprint_whatever_the_set_order():
    a = _policy()
    b = Policy(capabilities={"http_post", "read_file"}, allowlist_hosts={"api.example.com"})
    assert policy_fingerprint(a) == policy_fingerprint(b)
    assert re.fullmatch(r"pf_[0-9a-f]{16}", policy_fingerprint(a))


def test_every_decision_setting_changes_it():
    base = policy_fingerprint(_policy())
    for change in (
        {"capabilities": {"read_file"}},
        {"allowlist_hosts": {"evil.example"}},
        {"env": "dev"},
        {"untrusted_content_stepup": True},
        {"transfer_stepup_threshold": 500},
        {"financial_actions": frozenset({"create_payment"})},
        {"pii_egress": {"card": "block"}},
    ):
        assert policy_fingerprint(dataclasses.replace(_policy(), **change)) != base, change
    p = _policy()
    p.sensitivity = {**p.sensitivity, "read_file": Sensitivity.HIGH}
    assert policy_fingerprint(p) != base


def test_secrets_and_the_version_label_never_go_in():
    assert "secret_fingerprints" not in FIELDS and "version" not in FIELDS
    p = _policy()
    q = dataclasses.replace(_policy(), version="v9", secret_fingerprints={"deadbeef" * 8})
    assert policy_fingerprint(p) == policy_fingerprint(q)


def test_an_unreadable_policy_gives_nothing_rather_than_raising():
    class Odd:
        @property
        def capabilities(self):
            raise RuntimeError("boom")

    assert policy_fingerprint(Odd()) == ""


def test_the_heartbeat_reports_it_and_follows_a_policy_change():
    rep = R.DecisionReporter("https://api.example.test", "xtrom_dp_t", heartbeat_interval=0)
    assert "policy_fingerprint" not in rep.heartbeat_event()  # nothing attached
    current = {"p": _policy()}
    rep.attach_policy(lambda: current["p"])
    first = rep.heartbeat_event()["policy_fingerprint"]
    current["p"] = _policy(env="dev")
    assert rep.heartbeat_event()["policy_fingerprint"] != first
    rep.attach_policy(lambda: (_ for _ in ()).throw(RuntimeError("source broke")))
    assert "policy_fingerprint" not in rep.heartbeat_event()  # a broken source never breaks the beat
