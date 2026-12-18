"""
CLI adapter for the differential-fuzz harness (engine-fuzz).

Reads one JSON case per line from stdin, adjudicates it with the Python
reference `xtrom.core.Engine`, and writes `VERDICT REASON_CODE` (space-separated)
followed by a newline to stdout. Emitting the reason_code is what lets the
harness catch a same-verdict / different-reason divergence (the bug class the
old verdict-only compare was structurally blind to).

Wire format (in):
    {"action":"wire_transfer","fail_closed":true,
     "args":[{"k":"amount","v":"1000","trust":"TRUSTED","secret":false}, ...]}

    Each arg may carry `lineage` ("user"|"known"|"delegated"|"typed"|"free"|anything, read as free) and `links`
    (hosts) — docs/design/VALUE-LINEAGE.md — so the fuzzers exercise value lineage too.

    `fail_closed` is OPTIONAL and defaults to True (the Python reference
    default). When present it selects the policy's unknown-action semantics so
    the harness can exercise BOTH the fail-closed (unknown→HIGH→sink) and the
    permissive (unknown→LOW) default paths and keep the Rust/Python policies in
    lockstep per case.

    `tuning` is OPTIONAL: {"untrusted_content_stepup": bool, "known_destinations": [str]} turns on
    balanced mode and known destinations for that case (design/CUSTOMER-TUNING.md), and
    {"transfer_stepup_threshold": number, "destructive_actions": [str], "financial_actions": [str],
    "amount_args": [str], "threshold_currency": str} sets the money and destructive holds
    (design/POLICY-THRESHOLDS.md), and {"pii_egress": {"card"|"ssn"|"emails": "allow"|"step_up"|"block"}} what
    personal data leaving to a destination off the allowlist does. Absent → strict and the built-in holds.

Wire format (out):
    ALLOW policy.allow\\n

The adapter uses the same policy the Rust harness uses in
`crates/engine-fuzz/src/main.rs::fixed_policy` so verdicts are directly
comparable. Keep the two policies in lockstep.

This file is on the enforcement-path allowlist for the invariants scan and
must not import network / clock / filesystem modules beyond stdin/stdout.
"""

from __future__ import annotations

import json
import sys

from xtrom.core import (
    TRANSFER_STEPUP_THRESHOLD,
    Engine,
    Label,
    Policy,
    Sensitivity,
    Trust,
    Value,
)


def _fixed_policy(fail_closed: bool = True, tuning: dict | None = None) -> Policy:
    """Must mirror crates/engine-fuzz/src/main.rs::fixed_policy exactly.

    `ghost_action` is deliberately granted as a capability but given NO
    sensitivity entry and is absent from every explicit set — so it exercises
    the UNKNOWN-ACTION default path (sens.get(action, HIGH if fail_closed else
    LOW)). `fail_closed` is threaded in so the harness can randomize it and test
    both the fail-closed and permissive unknown-action branches.
    """
    return Policy(
        capabilities={
            "read_file",
            "wire_transfer",
            "http_post",
            "send_email",
            "list_dir",
            "rds_delete",
            "custom_write",  # Custom MEDIUM action, NOT in SINK_ACTIONS
            "ghost_action",  # UNKNOWN action: in caps, NO sensitivity entry, not a sink
            "remember",  # Memory-write tool, LOW: a secret written to memory still needs approval
        },
        sensitivity={
            "read_file": Sensitivity.LOW,
            "list_dir": Sensitivity.LOW,
            "http_post": Sensitivity.MEDIUM,
            "custom_write": Sensitivity.MEDIUM,  # Exercises the sens>=MEDIUM sink gate
            "remember": Sensitivity.LOW,
            "send_email": Sensitivity.HIGH,
            "wire_transfer": Sensitivity.HIGH,
            "rds_delete": Sensitivity.HIGH,
            # NOTE: ghost_action intentionally absent → default (unknown) path.
        },
        allowlist_hosts={"api.trusted.example"},
        env="prod",
        version="fuzz",
        fail_closed=fail_closed,
        untrusted_content_stepup=bool((tuning or {}).get("untrusted_content_stepup", False)),
        known_destinations={str(d) for d in (tuning or {}).get("known_destinations") or []},
        transfer_stepup_threshold=(tuning or {}).get("transfer_stepup_threshold", TRANSFER_STEPUP_THRESHOLD),
        destructive_actions=frozenset(str(a) for a in (tuning or {}).get("destructive_actions") or []),
        financial_actions=frozenset(str(a) for a in (tuning or {}).get("financial_actions") or []),
        amount_args=frozenset(str(a) for a in (tuning or {}).get("amount_args") or []),
        threshold_currency=str((tuning or {}).get("threshold_currency") or ""),
        pii_egress={str(k): str(v) for k, v in ((tuning or {}).get("pii_egress") or {}).items()},
        allowlisted_reads=bool((tuning or {}).get("allowlisted_reads", False)),
        fetch_actions=frozenset(str(a) for a in (tuning or {}).get("fetch_actions") or []),
    )


def _tuning_key(case: dict) -> tuple:
    t = case.get("tuning") or {}
    return (
        bool(t.get("untrusted_content_stepup", False)),
        tuple(sorted(str(d) for d in t.get("known_destinations") or [])),
        t.get("transfer_stepup_threshold", TRANSFER_STEPUP_THRESHOLD),
        tuple(sorted(str(a) for a in t.get("destructive_actions") or [])),
        tuple(sorted(str(a) for a in t.get("financial_actions") or [])),
        tuple(sorted(str(a) for a in t.get("amount_args") or [])),
        str(t.get("threshold_currency") or ""),
        tuple(sorted((str(k), str(v)) for k, v in (t.get("pii_egress") or {}).items())),
        bool(t.get("allowlisted_reads", False)),
        tuple(sorted(str(a) for a in t.get("fetch_actions") or [])),
    )


def _case_to_args(case: dict):
    """Build the args map. Trust handling exercises fail-closed labeling:

    * "TRUSTED"   → a Value labeled TRUSTED
    * "UNTRUSTED" → a Value labeled UNTRUSTED
    * "" (empty)  → an UNLABELED plain value (not a Value). This is the genuine
                    Path: _authorize() sees a non-Value arg, cannot tell
                    "trusted" from "never labeled", and MUST treat it as
                    UNTRUSTED (fail-closed). We pass the raw string so the
                    engine's own fail-closed labeling runs, rather than pre-labeling it.
    """
    out: dict = {}
    for i, a in enumerate(case.get("args", [])):
        raw_trust = a.get("trust", "")
        is_secret = bool(a.get("secret", False))
        v = a.get("v", "")
        if raw_trust == "":
            # Unlabeled → let the engine apply fail-closed labeling itself.
            out[a["k"]] = v
            continue
        # KNOWN MASKED GAP (R4 — documentation only, no logic change here):
        # the wire `secret` flag sets Label.is_secret DIRECTLY, bypassing
        # xtrom.core.looks_like_secret() / the broker-minted secret fingerprint.
        # The engine's Rule 2 (secret-at-sink) therefore trusts the caller's claim.
        # This is SAFE TODAY only because xtrom.core._authorize evaluates Rule 1
        # (untrusted → sink → BLOCK) BEFORE the secret rule: any untrusted arg at a
        # sink is already blocked regardless of its secret flag, so a forged/omitted
        # secret flag on an untrusted arg cannot FAIL-OPEN. A FUTURE REORDERING that
        # moved the secret rule ahead of Rule 1 (or evaluated secret handling on an
        # untrusted-but-unblocked path) would expose this: an attacker-controlled arg
        # could then set secret=false to dodge the egress BLOCK. If the rule order is
        # ever changed, the wire secret flag MUST be re-validated against
        # looks_like_secret rather than trusted verbatim.
        trust = Trust.UNTRUSTED if raw_trust == "UNTRUSTED" else Trust.TRUSTED
        lbl = Label(
            trust=trust,
            is_secret=is_secret,
            origin=f"fuzz:{i}",
            lineage=str(a.get("lineage", "")),
            links=tuple(str(h) for h in a.get("links") or ()),
        )
        out[a["k"]] = Value(data=v, label=lbl)
    return out


def main() -> int:
    # Engines keyed by the per-case fail_closed flag and tuning so we don't rebuild a Policy every
    # line. Default is the fail-closed, strict engine (Python reference default).
    engines: dict = {}
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            case = json.loads(raw)
            risk = float(case.get("risk", 0.0))
            fail_closed = bool(case.get("fail_closed", True))
            key = (fail_closed, _tuning_key(case))
            if key not in engines:
                engines[key] = Engine(policy=_fixed_policy(fail_closed, case.get("tuning")), identity="fuzz")
            decision = engines[key].authorize(case["action"], _case_to_args(case), risk=risk)
            # Emit "VERDICT REASON_CODE" so the harness can compare BOTH. The
            # reason_code is the stable machine key (see xtrom.core.ReasonCode).
            sys.stdout.write(f"{decision.verdict.value} {decision.reason_code}\n")
        except Exception as ex:  # noqa: BLE001 — fail-closed on adapter errors
            # Fail-closed: BLOCK with the fail_closed reason code.
            sys.stdout.write("BLOCK fail_closed\n")
            sys.stderr.write(f"adapter-error: {type(ex).__name__}: {ex}\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
