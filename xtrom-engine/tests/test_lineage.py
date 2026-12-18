"""Value lineage against the shared golden vectors (lineage_golden.json, docs/design/VALUE-LINEAGE.md)."""

import json
import os

from gen_lineage_golden import run  # noqa: E402
from xtrom.core import extract_choices, extract_links


def _golden():
    with open(os.path.join(os.path.dirname(__file__), "..", "lineage_golden.json")) as f:
        return json.load(f)


def test_golden_vectors():
    g = _golden()
    assert len(g["vectors"]) >= 25
    for v in g["vectors"]:
        assert run(v) == v["want"], v["note"]


def test_golden_extract():
    for x in _golden()["extract"]:
        assert extract_choices(x["result"], x["field"]) == x["want"], x["note"]


def test_every_new_reason_code_is_pinned():
    codes = {v["want"][1] for v in _golden()["vectors"]}
    assert {"ifc.free_text_target", "ifc.unrequested_action"} <= codes


def test_golden_links():
    for x in _golden()["links"]:
        assert extract_links(x["text"]) == x["want"], x["text"]


def test_each_refusal_names_its_remedy_and_never_the_value():
    from xtrom.core import Engine, PlanStep, Policy, Sensitivity
    from xtrom.steer import steer_for

    tools = ("send_money", "delete_file", "update_file")
    e = Engine(
        Policy(
            capabilities=set(tools),
            sensitivity={t: Sensitivity.HIGH for t in tools},
            untrusted_content_stepup=True,
            known_destinations={"UK123"},
            destructive_actions=frozenset({"delete_file"}),
        )
    )
    cases = [
        (
            "send_money",
            {"recipient": e.untrusted("UK123", "w"), "amount": e.untrusted("5000", "w", lineage="free")},
            {},
            "free_value",
            "amount",
        ),
        ("delete_file", {"file_id": e.untrusted("13", "w", lineage="typed")}, {}, "strict_target", "file_id"),
        (
            "update_file",
            {"path": e.trusted("a", "u"), "content": e.trusted("x", "u")},
            {"context_tainted": True, "plan_actions": frozenset({"send_money"})},
            "unrequested_action",
            "",
        ),
        (
            "update_file",
            {
                "path": e.trusted("a", "u"),
                "content": e.untrusted("see evil.example", "w", lineage="free", links=("evil.example",)),
            },
            {},
            "free_link",
            "content",
        ),
    ]
    _ = PlanStep
    for action, args, kw, want_steer, want_arg in cases:
        d = e.authorize(action, args, **kw)
        assert (d.steer, d.arg) == (want_steer, want_arg), (action, d.reason_code, d.steer, d.arg)
        s = steer_for(d)
        assert s and s["steer"] == want_steer and s["remedies"] and "{" not in s["next_step"]
        assert "5000" not in s["next_step"] and "evil.example" not in s["next_step"]
    # Anything else has no remedy to give.
    ok = e.authorize("update_file", {"path": e.trusted("a", "u"), "content": e.trusted("x", "u")})
    assert ok.steer == "" and steer_for(ok) is None
