"""`xtrom scan` must judge an MCP tool exactly as the gateway will: the same canonical form and hash (so a lock
file's pins match), the same flags and findings, and the same side-effect verdict. The gateway writes the expected
values into xtrom-engine/tool_integrity_golden.json."""

from __future__ import annotations

import json
import os

import pytest
from xtrom_sdk.local import toolscan

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "..", "xtrom-engine", "tool_integrity_golden.json"), encoding="utf-8") as f:
    GOLDEN = json.load(f)


def test_rules_are_the_gateways():
    assert toolscan.RULES == GOLDEN["rules"]


@pytest.mark.parametrize("v", GOLDEN["vectors"], ids=[v["name"] for v in GOLDEN["vectors"]])
def test_golden_vector(v):
    got = toolscan.analyze_tool(v["tool"])
    assert got["ok"] == v["ok"]
    if not v["ok"]:
        return
    assert got["name"] == v["tool_name"]
    assert got["canonical"] == v["canonical"]
    assert got["hash"] == v["hash"]
    assert got["flags"] == (v.get("flags") or [])
    assert got["findings"] == (v.get("findings") or [])


def test_golden_side_effects():
    for s in GOLDEN["side_effects"]:
        assert toolscan.side_effects(s["tool"]) == s["side_effects"], s["tool"]


def test_decoded_definition_hashes_like_its_text():
    # Decoded with toolscan.loads, as scan does for whole responses (json.loads would turn -0 into 0).
    for v in GOLDEN["vectors"]:
        if v["ok"]:
            assert toolscan.analyze_tool(toolscan.loads(v["tool"]))["hash"] == v["hash"], v["name"]


def test_go_number_matches_go():
    cases = {1.0: "1", 1e20: "100000000000000000000", 1e21: "1e+21", 1e-6: "0.000001", 1e-7: "1e-7",
             -0.0: "-0", 0.1: "0.1", 2.5e300: "2.5e+300", 5e-324: "5e-324", 123.456: "123.456"}  # fmt: skip
    for f, want in cases.items():
        assert toolscan._go_number(f) == want, f
