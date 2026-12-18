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
