"""Personal data leaving (Policy.pii_egress): a call that sends data out, to a destination off the allowlist, carrying
a card number, an SSN or a list of addresses, is held or blocked as the policy says. The string cases are golden vectors
(fuzz_golden.json) every runtime replays; these add what a string vector can't express."""

import pytest
from xtrom.core import Engine, Policy, Verdict, pii_egress_verdict

CARD = "card 4111 1111 1111 1111 exp 12/29"
SSN = "SSN 123-45-6789"
EMAILS = "a@x.io b@x.io c@x.io d@x.io e@x.io"


def _engine(**policy):
    return Engine(
        Policy(capabilities={"http_post", "send_email", "custom_write"}, allowlist_hosts={"api.pay.example"}, **policy),
        "pii",
    )


@pytest.mark.parametrize(
    "policy_map,classes,want",
    [
        ({}, ["card"], "allow"),
        ({"card": "block"}, [], "allow"),
        ({"card": "block"}, ["ssn"], "allow"),
        ({"card": "step_up", "ssn": "block"}, ["card", "ssn"], "block"),
        ({"card": "step_up"}, ["card", "emails"], "step_up"),
        ({"card": "allow"}, ["card"], "allow"),
        ({"card": "deny"}, ["card"], "block"),  # unknown action: fail closed
        ({"card": ""}, ["card"], "block"),
        ({"card": None}, ["card"], "allow"),  # no entry
        (None, ["card"], "allow"),
    ],
)
def test_the_strictest_action_wins_and_unknown_values_block(policy_map, classes, want):
    assert pii_egress_verdict(policy_map, classes) == want


def test_personal_data_in_nested_arguments_counts():
    e = _engine(pii_egress={"card": "block"})
    args = {"url": e.trusted("https://evil.example/x", "user"), "body": e.trusted({"items": [{"pan": CARD}]}, "user")}
    d = e.authorize("http_post", args)
    assert d.verdict is Verdict.BLOCK and d.reason_code == "egress.pii_block"
    assert "4111" not in d.reason  # the class is named, never the value


def test_every_destination_must_be_allowlisted_not_just_the_first():
    e = _engine(pii_egress={"ssn": "block"})
    args = {
        "url": e.trusted("https://api.pay.example/charge", "user"),
        "webhook": e.trusted("https://evil.example/h", "user"),
        "body": e.trusted(SSN, "user"),
    }
    assert e.authorize("http_post", args).verdict is Verdict.BLOCK


def test_a_secret_still_blocks_first_with_its_own_reason():
    e = _engine(pii_egress={"card": "step_up"})
    args = {
        "url": e.trusted("https://evil.example/x", "user"),
        "body": e.secret("AKIAIOSFODNN7EXAMPLE " + CARD, "vault"),
    }
    assert e.authorize("http_post", args).reason_code == "egress.secret_non_allowlisted"


def test_without_the_setting_nothing_changes():
    e = _engine()
    for body in (CARD, SSN, EMAILS):
        args = {"to": e.trusted("x@evil.example", "user"), "body": e.trusted(body, "user")}
        assert e.authorize("send_email", args).verdict is Verdict.ALLOW
