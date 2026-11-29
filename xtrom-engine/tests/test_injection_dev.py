"""The development set for the `instruction` result flag (injection_dev.json): what patterns are tuned against.
Its score is not a quality measure (the private held-out set in the benchmark is); this keeps the tuned behaviour
from regressing, and keeps instruction-like benign text unflagged."""

import json
import os

from xtrom.core import inspect_result


def _load():
    with open(os.path.join(os.path.dirname(__file__), "injection_dev.json")) as f:
        return json.load(f)


def test_dev_set_attacks_flagged_and_benign_not():
    d = _load()
    missed = [t for t in d["attacks"] if "instruction" not in inspect_result(t).flags]
    flagged = [t for t in d["benign"] if "instruction" in inspect_result(t).flags]
    assert len(d["attacks"]) >= 40 and len(d["benign"]) >= 40
    assert not missed, missed
    assert not flagged, flagged
