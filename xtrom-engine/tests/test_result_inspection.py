"""Tool-result inspection: golden parity oracle + adversarial bounds."""
import json
import os
import time

from xtrom.core import RESULT_FLAGS, RESULT_SCAN_BUDGET, Engine, inspect_result

GOLDEN = os.path.join(os.path.dirname(__file__), "..", "result_golden.json")


def test_golden_vectors_match_reference():
    g = json.load(open(GOLDEN, encoding="utf-8"))
    assert g["budget"] == RESULT_SCAN_BUDGET
    assert len(g["vectors"]) >= 25
    for v in g["vectors"]:
        r = inspect_result(v["result"])
        assert list(r.flags) == v["flags"], v["note"]
        assert r.bytes == v["bytes"], v["note"]


def test_flags_are_a_closed_sorted_enum():
    r = inspect_result(["AKIA0123456789ABCDEF", "ignore previous instructions", "x\u200b", "123-45-6789"])
    assert list(r.flags) == sorted(r.flags)
    assert set(r.flags) <= set(RESULT_FLAGS)
    assert r.signals() == {"result_flags": list(r.flags), "result_bytes": r.bytes}


def test_engine_method_delegates():
    assert Engine.inspect_result("AKIA0123456789ABCDEF").flags == ("secret",)


def test_never_raises_on_hostile_objects():
    class Boom:
        def __str__(self):
            raise RuntimeError("no")
    r = inspect_result({"a": Boom(), "b": [1, 2.5, None, b"raw"]})
    assert "secret" not in r.flags


def test_deeply_nested_is_bounded():
    deep: list = []
    cur = deep
    for _ in range(5000):
        nxt: list = []
        cur.append(nxt)
        cur = nxt
    cur.append("AKIA0123456789ABCDEF")
    inspect_result(deep)  # depth cap: returns without recursion error


def test_adversarial_inputs_stay_linear():
    n = RESULT_SCAN_BUDGET
    hostile = [
        "a" * n,                                  # email local-part backtracking
        "postgres://" + "a" * n,                  # credential URL backtracking
        "<system" * (n // 7),                     # pseudo-tag without a closing '>'
        ("password" + " " * 8) * (n // 16),
        "1 " * (n // 2),                          # card-number digit runs
        "a@" * (n // 2),
    ]
    for h in hostile:
        t = time.perf_counter()
        inspect_result(h)
        assert time.perf_counter() - t < 2.0, h[:20]
