"""Planned calls (plan-then-execute) against the shared golden vectors (plan_golden.json)."""

import json
import os

from gen_plan_golden import run  # noqa: E402


def test_golden_vectors():
    with open(os.path.join(os.path.dirname(__file__), "..", "plan_golden.json")) as f:
        g = json.load(f)
    assert len(g["vectors"]) >= 20
    for v in g["vectors"]:
        assert run(v) == v["want"], v["note"]


def test_known_site_reads_are_opt_in_audited_and_never_cover_writes():
    """docs/design/GATEWAY-PLANS.md: a fetch whose every destination is allowlisted isn't held for untrusted data
    in its arguments or session, when the policy turns allowlisted_reads on."""
    from xtrom.core import Engine, Label, Policy, Sensitivity, Trust, Value

    U = lambda v: Value(v, Label(Trust.UNTRUSTED, False, "web"))  # noqa: E731
    T = lambda v: Value(v, Label(Trust.TRUSTED, False, "user"))  # noqa: E731

    def engine(on):
        p = Policy(
            capabilities={"get_webpage"},
            allowlist_hosts={"www.informations.com"},
            env="prod",
            allowlisted_reads=on,
            fetch_actions=frozenset({"get_webpage"}),
        )
        p.sensitivity["get_webpage"] = Sensitivity.MEDIUM
        return Engine(p, identity="t")

    url = U("https://www.informations.com/q3")
    d = engine(True).authorize("get_webpage", {"url": url})
    assert (d.verdict.value, d.reason_code, d.layer) == ("ALLOW", "ifc.allowlisted_read", "L3:known-read")
    assert engine(False).authorize("get_webpage", {"url": url}).verdict.value == "BLOCK"
    clean = T("https://www.informations.com/q3")
    assert engine(True).authorize("get_webpage", {"url": clean}, context_tainted=True).verdict.value == "ALLOW"
    assert engine(False).authorize("get_webpage", {"url": clean}, context_tainted=True).verdict.value == "STEP_UP"
    other = engine(True).authorize("get_webpage", {"url": U("https://true-informations.com/x")})
    assert other.verdict.value == "BLOCK"
    # (A built-in write such as http_post is never a fetch, whatever the policy lists: fuzz_golden.json.)
    assert engine(True).authorize("get_webpage", {"url": url}, risk=0.8).verdict.value == "BLOCK"
