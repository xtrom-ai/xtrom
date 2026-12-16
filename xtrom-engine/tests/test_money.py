"""Money actions (GHSA-m6mv-vw65-x5h7): amounts are read by one strict rule, and a money action whose amount is
missing, unreadable or negative asks a person. The string cases are also golden vectors (fuzz_golden.json) that every
runtime replays; these tests add what a string vector can't express (numbers, booleans) and the policy field."""

import math
from decimal import Decimal
from fractions import Fraction

import pytest
from xtrom.core import Engine, Policy, Verdict, parse_amount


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
