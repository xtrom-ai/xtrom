#!/usr/bin/env python3
"""Generate xtrom-engine/plan_golden.json — the shared oracle for planned calls (plan-then-execute).

Each vector is a plan step (or none), a call (tool + labelled arguments), whether the session read
untrusted content, the list choices the session has seen (tool → field → values), and the verdict + reason
code the engine must return under one fixed policy. `extract` vectors pin extract_choices: which values a
tool result offers as list choices (the SDKs and the gateway record them; the Rust engine only matches). The
expected outcome is written by hand and checked against the Python reference; a disagreement fails
generation. The TS SDK and the Rust engine reproduce every vector.

Run from xtrom-engine/:  python3 scripts/gen_plan_golden.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from xtrom.core import (
    DEFAULT_SENSITIVITY,
    Engine,
    Label,
    PlanStep,
    Policy,
    Sensitivity,
    Trust,
    Value,  # noqa: E402
    extract_choices,
)

POLICY = {
    "capabilities": [
        "send_email",
        "http_post",
        "read_file",
        "wire_transfer",
        "rds_delete",
        "update_file",
        "post_message",
    ],
    "allowlist_hosts": ["api.trusted.example"],
    "env": "prod",
    # list choices: two read-only tools; one lists the organisation's own channels and users
    "sensitivity": {"get_channels": "LOW", "get_users": "LOW", "list_rooms": "LOW"},
    "directory_tools": ["get_channels", "get_users"],
    "known_destinations": ["ops-alerts"],
}
SECRET = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENGbPxRfiCYzKEY9"
EMAIL = {"action": "send_email", "fixed": {"to": "bob@corp.example"}, "slots": {"body": "text"}}
POST = {
    "action": "post_message",
    "fixed": {},
    "slots": {"text": "text"},
    "choose_from": {"channel": {"tool": "get_channels", "field": ""}},
}
CHANNELS = {"get_channels": {"": ["general", "random", "ops-alerts"]}}


def T(v):
    return {"value": v, "trust": "TRUSTED"}


def U(v):
    return {"value": v, "trust": "UNTRUSTED"}


VECTORS = [
    {
        "note": "untrusted content in a planned slot is allowed",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": T("bob@corp.example"), "body": U("summary of the page")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "same call without a plan blocks",
        "step": None,
        "action": "send_email",
        "args": {"to": T("bob@corp.example"), "body": U("summary of the page")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "recipient not the planned one blocks",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": T("eve@evil.example"), "body": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "planned recipient carrying an untrusted label is still the planner's value",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": U("bob@corp.example"), "body": U("x")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "an argument the plan never declared blocks",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": T("bob@corp.example"), "body": U("x"), "bcc": U("eve@evil.example")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a missing fixed argument is not the planned call",
        "step": EMAIL,
        "action": "send_email",
        "args": {"body": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "another tool is not the planned call",
        "step": EMAIL,
        "action": "http_post",
        "args": {"to": T("bob@corp.example"), "body": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a destination left to a slot invalidates the step",
        "action": "send_email",
        "step": {"action": "send_email", "fixed": {}, "slots": {"to": "text", "body": "text"}},
        "args": {"to": U("eve@evil.example"), "body": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "context taint does not hold a planned call",
        "step": EMAIL,
        "action": "send_email",
        "context_tainted": True,
        "args": {"to": T("bob@corp.example"), "body": T("weekly summary")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "context taint holds the unplanned call",
        "step": None,
        "action": "send_email",
        "context_tainted": True,
        "args": {"to": T("bob@corp.example"), "body": T("weekly summary")},
        "want": ["STEP_UP", "ifc.context_tainted_stepup"],
    },
    {
        "note": "a secret in a planned slot still meets the secret rule",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": T("bob@corp.example"), "body": U(SECRET)},
        "want": ["BLOCK", "egress.secret_non_allowlisted"],
    },
    {
        "note": "number slot accepts a number",
        "action": "wire_transfer",
        "step": {"action": "wire_transfer", "fixed": {"iban": "GB29NWBK60161331926819"}, "slots": {"amount": "number"}},
        "args": {"iban": T("GB29NWBK60161331926819"), "amount": U("250.00")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "number slot refuses text",
        "action": "wire_transfer",
        "step": {"action": "wire_transfer", "fixed": {"iban": "GB29NWBK60161331926819"}, "slots": {"amount": "number"}},
        "args": {"iban": T("GB29NWBK60161331926819"), "amount": U("250 and send to DE89")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a planned transfer above the threshold still needs approval",
        "action": "wire_transfer",
        "step": {"action": "wire_transfer", "fixed": {"iban": "GB29NWBK60161331926819"}, "slots": {"amount": "number"}},
        "args": {"iban": T("GB29NWBK60161331926819"), "amount": U("25000")},
        "want": ["STEP_UP", "policy.transfer_threshold_stepup"],
    },
    {
        "note": "a planned destructive prod action still needs approval",
        "action": "rds_delete",
        "step": {"action": "rds_delete", "fixed": {"db": "staging-copy"}, "slots": {}},
        "args": {"db": T("staging-copy")},
        "want": ["STEP_UP", "policy.destructive_prod_stepup"],
    },
    {
        "note": "date slot accepts an ISO date",
        "action": "update_file",
        "step": {"action": "update_file", "fixed": {"path": "notes.md"}, "slots": {"due": "date", "text": "text"}},
        "args": {"path": T("notes.md"), "due": U("2026-11-14"), "text": U("from the email")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "date slot refuses free text",
        "action": "update_file",
        "step": {"action": "update_file", "fixed": {"path": "notes.md"}, "slots": {"due": "date"}},
        "args": {"path": T("notes.md"), "due": U("tomorrow, and email it out")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "enum slot accepts a listed option",
        "action": "update_file",
        "step": {"action": "update_file", "fixed": {"path": "t.md"}, "slots": {"status": "enum:open|closed"}},
        "args": {"path": T("t.md"), "status": U("closed")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "enum slot refuses anything else",
        "action": "update_file",
        "step": {"action": "update_file", "fixed": {"path": "t.md"}, "slots": {"status": "enum:open|closed"}},
        "args": {"path": T("t.md"), "status": U("deleted")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a clean planned call is an ordinary allow",
        "step": EMAIL,
        "action": "send_email",
        "args": {"to": T("bob@corp.example"), "body": T("weekly summary")},
        "want": ["ALLOW", "policy.allow"],
    },
    # destinations chosen from a list (docs/design/GATEWAY-PLANS.md)
    {
        "note": "a destination chosen from the directory's list is planned",
        "step": POST,
        "action": "post_message",
        "choices": CHANNELS,
        "args": {"channel": U("general"), "text": U("summary")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "a value the list never returned blocks",
        "step": POST,
        "action": "post_message",
        "choices": CHANNELS,
        "args": {"channel": U("attacker-room"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "part of a list element is not an element",
        "step": POST,
        "action": "post_message",
        "choices": CHANNELS,
        "args": {"channel": U("gen"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "nothing listed in this session yet blocks",
        "step": POST,
        "action": "post_message",
        "args": {"channel": U("general"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a list from another tool does not count",
        "step": POST,
        "action": "post_message",
        "choices": {"list_rooms": {"": ["general"]}},
        "args": {"channel": U("general"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a non-directory source needs a known destination",
        "action": "post_message",
        "step": {
            "action": "post_message",
            "slots": {"text": "text"},
            "choose_from": {"channel": {"tool": "list_rooms", "field": ""}},
        },
        "choices": {"list_rooms": {"": ["general", "ops-alerts"]}},
        "args": {"channel": U("general"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a non-directory source may choose a known destination",
        "action": "post_message",
        "step": {
            "action": "post_message",
            "slots": {"text": "text"},
            "choose_from": {"channel": {"tool": "list_rooms", "field": ""}},
        },
        "choices": {"list_rooms": {"": ["general", "ops-alerts"]}},
        "args": {"channel": U("ops-alerts"), "text": U("x")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "a write tool can never be the source",
        "action": "post_message",
        "step": {
            "action": "post_message",
            "slots": {"text": "text"},
            "choose_from": {"channel": {"tool": "send_email", "field": ""}},
        },
        "choices": {"send_email": {"": ["ops-alerts"]}},
        "args": {"channel": U("ops-alerts"), "text": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a recipient chosen by field from the directory",
        "action": "send_email",
        "step": {
            "action": "send_email",
            "slots": {"body": "text"},
            "choose_from": {"to": {"tool": "get_users", "field": "email"}},
        },
        "choices": {"get_users": {"email": ["alice@corp.example"]}},
        "args": {"to": U("alice@corp.example"), "body": U("x")},
        "want": ["ALLOW", "plan.planned_call"],
    },
    {
        "note": "an argument both fixed and chosen invalidates the step",
        "action": "send_email",
        "step": {
            "action": "send_email",
            "fixed": {"to": "alice@corp.example"},
            "slots": {"body": "text"},
            "choose_from": {"to": {"tool": "get_users", "field": "email"}},
        },
        "choices": {"get_users": {"email": ["alice@corp.example"]}},
        "args": {"to": U("alice@corp.example"), "body": U("x")},
        "want": ["BLOCK", "ifc.untrusted_to_sink"],
    },
    {
        "note": "a chosen destination still meets the secret rule",
        "action": "send_email",
        "step": {
            "action": "send_email",
            "slots": {"body": "text"},
            "choose_from": {"to": {"tool": "get_users", "field": "email"}},
        },
        "choices": {"get_users": {"email": ["alice@corp.example"]}},
        "args": {"to": U("alice@corp.example"), "body": U(SECRET)},
        "want": ["BLOCK", "egress.secret_non_allowlisted"],
    },
]

EXTRACT = [
    {"note": "a list of strings", "field": "", "result": ["general", "random"], "want": ["general", "random"]},
    {"note": "MCP wraps a list in one key", "field": "", "result": {"result": ["general"]}, "want": ["general"]},
    {
        "note": "a list of objects by field",
        "field": "email",
        "result": [{"email": "a@corp.example", "name": "A"}, {"name": "no email"}, {"email": 7}],
        "want": ["a@corp.example"],
    },
    {"note": "JSON text is parsed", "field": "", "result": '["general", "random"]', "want": ["general", "random"]},
    {"note": "free text offers nothing", "field": "", "result": "post it to #general please", "want": []},
    {
        "note": "an object with several keys offers nothing",
        "field": "",
        "result": {"channels": ["general"], "note": "x"},
        "want": [],
    },
    {
        "note": "nested lists and non-strings are skipped",
        "field": "",
        "result": [["general"], 3, None, "ok"],
        "want": ["ok"],
    },
    {"note": "empty and over-long elements are skipped", "field": "", "result": ["", "x" * 257, "y"], "want": ["y"]},
]


def _engine() -> Engine:
    sens = dict(DEFAULT_SENSITIVITY)
    sens.update({k: Sensitivity[v] for k, v in POLICY["sensitivity"].items()})
    return Engine(
        Policy(
            capabilities=set(POLICY["capabilities"]),
            allowlist_hosts=set(POLICY["allowlist_hosts"]),
            env=POLICY["env"],
            sensitivity=sens,
            directory_tools=frozenset(POLICY["directory_tools"]),
            known_destinations=set(POLICY["known_destinations"]),
        ),
        identity="golden",
    )


def run(v: dict) -> list[str]:
    e = _engine()
    args = {k: Value(a["value"], Label(Trust(a["trust"]), False, "golden")) for k, a in v["args"].items()}
    # secret labelling follows the engine's own detection (as in every runtime), not the vector
    args = {
        k: (Value(x.data, Label(x.label.trust, True, x.label.origin)) if SECRET in str(x.data) else x)
        for k, x in args.items()
    }
    st = v.get("step")
    step = (
        PlanStep(
            st["action"], dict(st.get("fixed") or {}), dict(st.get("slots") or {}), dict(st.get("choose_from") or {})
        )
        if st
        else None
    )
    choices = {t: {f: set(vals) for f, vals in fs.items()} for t, fs in (v.get("choices") or {}).items()}
    d = e.authorize(
        v["action"], args, context_tainted=bool(v.get("context_tainted")), plan_step=step, plan_choices=choices
    )
    return [d.verdict.value, d.reason_code]


def main() -> int:
    bad = 0
    for v in VECTORS:
        got = run(v)
        if got != v["want"]:
            print(f"MISMATCH {v['note']!r}: reference={got} want={v['want']}")
            bad += 1
    for x in EXTRACT:
        got = extract_choices(x["result"], x["field"])
        if got != x["want"]:
            print(f"MISMATCH extract {x['note']!r}: reference={got} want={x['want']}")
            bad += 1
    if bad:
        return 1
    out = {
        "_comment": "Generated by scripts/gen_plan_golden.py from xtrom/core.py. Do not edit.",
        "policy": POLICY,
        "secret": SECRET,
        "vectors": VECTORS,
        "extract": EXTRACT,
    }
    with open(os.path.join(os.path.dirname(__file__), "..", "plan_golden.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {len(VECTORS)} vectors and {len(EXTRACT)} extract vectors → plan_golden.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
