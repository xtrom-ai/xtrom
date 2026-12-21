"""Allowances: a human approval for a held call (STEP_UP), scoped so the same kind of call isn't held
again (design/APPROVAL-ALLOWANCES.md). Reference implementation; the control plane, Go gateway,
TS SDK and Rust engine are gated on ../allowance_golden.json, generated from this module.

An allowance is consulted only after the engine returns STEP_UP, never for a BLOCK. It covers the
same tool, the same destination and the same or cleaner data, and it always expires.
"""

from __future__ import annotations

from collections.abc import Iterable

# Holds a human can answer for a flow, and the scopes each may take. A probabilistic score has no
# stable "same call" identity, so risk.elevated_stepup is never covered.
COVERABLE: dict[str, tuple[str, ...]] = {
    "ifc.untrusted_content_stepup": ("call", "session", "window"),
    "ifc.context_tainted_stepup": ("call", "session", "window"),
    "policy.destructive_prod_stepup": ("call", "session", "window"),
    "policy.transfer_threshold_stepup": ("call",),
    "egress.secret_to_durable_sink": ("call",),
    "egress.pii_stepup": ("call",),  # personal data: each call carries different data, so this call only
}
DATA_RANK = {"clean": 0, "context": 1, "untrusted": 2}
_SCOPE_ORDER = {"call": 0, "session": 1, "window": 2}
REASON_CODE = "approval.allowance"
LAYER = "L4:approval"


def data_condition(hold: dict) -> str:
    if hold.get("tainted"):
        return "untrusted"
    if hold.get("context_tainted"):
        return "context"
    return "clean"


def match(allowances: Iterable[dict], hold: dict, now: float, spent: Iterable[str] = ()) -> dict | None:
    """The live allowance covering `hold`, narrowest scope first, or None.

    hold: {action, reason_code, dest_fp, session_id, call_fp, tainted, context_tainted, call_only}
    `call_only` (docs/design/APPROVAL-INTEGRITY.md): the held call has an untrusted deciding value other than its
    destination, so only an approval of this exact call covers it: a session or window approval saw one value and
    must not cover the next one.
    allowance: {id, action, scope, dest_fp, data, session_id?, call_fp?, expires_at, revoked_at?, uses_left?}
    `spent`: ids of `call` allowances already used locally since the last bundle."""
    scopes = COVERABLE.get(str(hold.get("reason_code") or ""))
    if not scopes:
        return None
    cond = DATA_RANK[data_condition(hold)]
    spent = set(spent)
    for a in sorted(allowances, key=lambda x: (_SCOPE_ORDER.get(str(x.get("scope")), 9), str(x.get("id", "")))):
        if a.get("revoked_at") or float(a.get("expires_at") or 0) <= now:
            continue
        if a.get("action") != hold.get("action") or a.get("scope") not in scopes:
            continue
        if hold.get("call_only") is not False and hold.get("call_only") is not None and a.get("scope") != "call":
            continue  # anything but an explicit False reads as call-only (fail closed)
        if a.get("data") not in DATA_RANK or DATA_RANK[a["data"]] < cond:
            continue  # same or cleaner data only, never dirtier
        if a["scope"] == "call":
            if (
                hold.get("call_fp")
                and a.get("call_fp") == hold.get("call_fp")
                and a["id"] not in spent
                and int(a.get("uses_left", 1)) > 0
            ):
                return a
            continue
        if not a.get("dest_fp") or a.get("dest_fp") != hold.get("dest_fp"):
            continue  # a wider scope always names a destination
        if a["scope"] == "session" and (not a.get("session_id") or a.get("session_id") != hold.get("session_id")):
            continue
        return a
    return None
