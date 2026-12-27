"""Money actions (GHSA-m6mv-vw65-x5h7, GHSA-g7p6-73hv-wv2c): amounts are read by one strict rule, and a money action
whose amount is missing, unreadable or negative asks a person. The string cases are also golden vectors
(fuzz_golden.json) that every runtime replays; these tests add what a string vector can't express (numbers, booleans,
nested values) and the policy field."""

import dataclasses
import datetime
import math
import random
import time
from decimal import Decimal
from fractions import Fraction
from typing import NamedTuple

import pytest
from xtrom.core import Engine, Policy, Verdict, assess_money, parse_amount


@pytest.mark.parametrize(
    "raw,want",
    [
        ("10000", 10000.0),
        ("1,000,000", 1_000_000.0),
        ("$50,000.25", 50000.25),
        ("USD 9,999.50", 9999.5),
        ("9999 EUR", 9999.0),
        ("₹ 500", None),  # a space after a sign is not allowed: only one after a code
        ("€1,234.56", 1234.56),
        (" 7 ", 7.0),
        (12, 12.0),
        (12.5, 12.5),
        (0, 0.0),
        (Decimal("500"), 500.0),  # Decimal is the usual Python money type; 0.4.6 first shipped without it
        (Decimal("12.50"), 12.5),
        (Fraction(1, 2), 0.5),
    ],
)
def test_readable_amounts(raw, want):
    assert parse_amount(raw) == want


@pytest.mark.parametrize(
    "raw",
    [
        "NaN",
        "nan",
        "inf",
        "-inf",
        "Infinity",
        "-5",
        "+5",
        "1e6",
        "0x10",
        "1_000",
        "12,34",
        "1,0000",
        ",100",
        "100,",
        "1.",
        ".5",
        "1.2.3",
        "10.500",
        "0.125",
        "",
        "   ",
        "USD",
        "$",
        "USD EUR",
        "$$5",
        "five",
        "5 dollars",
        "1" * 65,
        True,
        False,
        None,
        -1,
        -0.5,
        math.nan,
        math.inf,
        Decimal("-1"),
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("1e400"),
        10**400,
        [5],
        {"v": 5},
    ],
)
def test_unreadable_amounts(raw):
    assert parse_amount(raw) is None


def _engine(**policy):
    return Engine(Policy(capabilities={"wire_transfer", "create_payment", "read_file"}, **policy), "money")


def test_numeric_amounts_follow_the_threshold():
    e = _engine()
    assert e.authorize("wire_transfer", {"amount": e.trusted(9_999, "user")}).verdict is Verdict.ALLOW
    assert e.authorize("wire_transfer", {"amount": e.trusted(10_001, "user")}).verdict is Verdict.STEP_UP
    assert e.authorize("wire_transfer", {"amount": e.trusted(True, "user")}).verdict is Verdict.STEP_UP


def test_every_amount_argument_counts_and_the_largest_decides():
    e = _engine()
    args = {"amount": e.trusted("100", "user"), "fee_amount": e.trusted("20,000", "user")}
    assert e.authorize("wire_transfer", args).verdict is Verdict.STEP_UP
    one_bad = {"amount": e.trusted("100", "user"), "fee_amount": e.trusted("lots", "user")}
    assert e.authorize("wire_transfer", one_bad).verdict is Verdict.STEP_UP


def test_financial_actions_are_tighten_only_sinks():
    plain = _engine()
    money = _engine(financial_actions=frozenset({"create_payment"}))
    big = {"amount": plain.trusted("20,000", "user")}
    assert plain.authorize("create_payment", big).verdict is Verdict.ALLOW
    assert money.authorize("create_payment", {"amount": money.trusted("20,000", "user")}).verdict is Verdict.STEP_UP
    # A declared money tool is a sink even when the policy rates it LOW: untrusted data in it is not allowed through.
    from xtrom.core import Sensitivity

    low = _engine(financial_actions=frozenset({"create_payment"}), sensitivity={"create_payment": Sensitivity.LOW})
    d = low.authorize("create_payment", {"amount": low.untrusted("50", "web:invoice")})
    assert d.verdict is Verdict.BLOCK
    assert low.authorize("read_file", {"path": low.trusted("/tmp/x", "user")}).verdict is Verdict.ALLOW


def test_decimal_amounts_follow_the_threshold():
    e = _engine()
    assert e.authorize("wire_transfer", {"amount": e.trusted(Decimal("500"), "user")}).verdict is Verdict.ALLOW
    assert e.authorize("wire_transfer", {"amount": e.trusted(Decimal("50000"), "user")}).verdict is Verdict.STEP_UP


# Amounts below the top level. Text is covered by the shared vectors; these are the shapes only Python passes.


@dataclasses.dataclass
class _Payment:
    iban: str
    amount: object


class _Pair(NamedTuple):
    iban: str
    amount: object


class _Client:
    """Not data: a handle a tool takes. It is never looked into."""

    def __init__(self):
        self.amount = 990_000


def _pay(args, **policy):
    e = _engine(**policy)
    return e.authorize("wire_transfer", {k: e.trusted(v, "user") for k, v in args.items()})


@pytest.mark.parametrize(
    "nested",
    [
        [{"amount": 990_000}],
        ({"amount": Decimal("990000")},),
        {"batch": [{"items": [{"payment_amount": "990,000"}]}]},
        {"totalAmount": 990_000},
        [_Payment("A", 990_000)],
        [_Pair("A", 990_000)],
        ['{"amount": 990000}'],
        b'{"amount": 990000}',
        [{"amount": 6_000}, {"amount": 6_000}],
        [{"amount": True}],
        [{"amount": None}],
        [{"amount": [5]}],
        [{"amount": -5}],
    ],
)
def test_nested_amounts_make_a_payment_wait(nested):
    d = _pay({"amount": 1, "payments": nested})
    assert (d.verdict, d.reason_code) == (Verdict.STEP_UP, "policy.transfer_threshold_stepup")
    assert d.target.get("amount_band") in (None, "gt_10k")  # never the band of the small `amount` alone


def test_readable_nested_amounts_within_the_threshold_still_run():
    assert _pay({"amount": 900, "lines": [{"amount": 400}, {"amount": "500"}]}).verdict is Verdict.ALLOW
    assert _pay({"amount": 900, "client": _Client(), "when": datetime.date(2026, 1, 1)}).verdict is Verdict.ALLOW


def test_the_reason_says_what_was_added_up_or_which_argument_cannot_be_read():
    assert "990000.0 (nested amounts added together) exceeds" in _pay({"amount": 1, "p": [{"amount": 990_000}]}).reason
    assert "cannot be read (in 'lines')" in _pay({"amount": 1, "lines": [{"amount": "lots"}]}).reason
    assert "cannot be read (in 'amount')" in _pay({"amount": "lots"}).reason
    # The argument's name, never a nested one, and not when the name could carry data.
    assert "cannot be read; approval" in _pay({"amount": 1, "acct 4111111111111111": [{"amount": "lots"}]}).reason


def test_the_band_uses_the_policys_amount_args():
    d = _pay({"amount": 1, "lines": [{"value": 990_000}]}, amount_args=frozenset({"value"}))
    assert (d.verdict, d.target["amount_band"]) == (Verdict.STEP_UP, "gt_10k")


def test_only_nested_amounts_is_still_no_amount():
    assert _pay({"payments": [{"amount": 5}]}).verdict is Verdict.STEP_UP


def test_a_structure_that_contains_itself_or_is_too_deep_waits():
    loop: list = []
    loop += [loop, loop]
    assert assess_money({"amount": 1, "payments": loop}, Policy(capabilities=set()))[0] == "unreadable"
    deep: object = {"note": "x"}
    for _ in range(40):
        deep = [deep]
    assert assess_money({"amount": 1, "payments": deep}, Policy(capabilities=set()))[0] == "unreadable"


def test_nested_currency_follows_the_threshold_currency():
    line = [{"amount": 5, "currency": "KWD"}]
    assert _pay({"amount": 5, "lines": line}, threshold_currency="USD").verdict is Verdict.STEP_UP
    assert _pay({"amount": 5, "lines": line}).verdict is Verdict.ALLOW
    assert _pay({"amount": 5, "lines": [{"currency": "usd"}]}, threshold_currency="USD").verdict is Verdict.ALLOW


def test_a_long_nested_text_is_read_in_linear_time():
    for text in (
        "[" + "'" * 300_000,
        '["' + "\\" * 300_000,
        "[" + "{" * 300_000,
        "[" + ' "a" ' * 60_000,
        "[" + "a:" * 150_000,
    ):
        t = time.perf_counter()
        _pay({"amount": 1, "memo": text})
        assert time.perf_counter() - t < 2, text[:10]


def test_an_added_argument_never_loosens_a_payment():
    rng = random.Random(7)
    names = ["amount", "totalAmount", "currency", "value", "note", "\\u0061mount", ""]
    values = ["5", "9000", "990000", '"1,000"', '"GBP 5"', "null", "{}", "[5]", '"don\'t"', '"KWD"']
    held = 0
    for _ in range(3_000):
        pairs = ", ".join(f'"{rng.choice(names)}": {rng.choice(values)}' for _ in range(rng.randint(0, 4)))
        text = list("[{" + pairs + "}]")
        for _ in range(rng.choice([0, 0, 1, 3])):  # broken text too
            text[rng.randrange(len(text))] = rng.choice(["", "'", '"', "\\", ":", "{", "]", ","])
        base = {"amount": rng.choice(["5", "9,999", "10,001", "x"])}
        cur = rng.choice(["", "USD"])
        before = _pay(base, threshold_currency=cur).verdict
        after = _pay({**base, "payload": "".join(text)}, threshold_currency=cur).verdict
        assert after is Verdict.STEP_UP or before is Verdict.ALLOW, (base, text)
        held += after is not before
    assert held > 300  # the nested amounts were reached
