"""Allowance matching reference (xtrom/allowances.py) against its golden vectors."""

import json
import os

from xtrom.allowances import match  # noqa: E402


def test_golden_vectors():
    with open(os.path.join(os.path.dirname(__file__), "..", "allowance_golden.json")) as f:
        g = json.load(f)
    assert g["vectors"]
    for v in g["vectors"]:
        got = match(v["allowances"], v["hold"], g["now"], v.get("spent", ()))
        assert (got["id"] if got else None) == v["want"], v["note"]
