#!/usr/bin/env python3
"""Generate xtrom-engine/allowance_golden.json — the shared oracle for allowance matching.

Each vector is a held call (the engine's STEP_UP signals), a list of allowances, a clock and the
locally spent ids, with the id that must match (or null). The expected id is written by hand and
checked against the reference (xtrom/allowances.py): a disagreement fails generation, so the file
can't drift from the rules. The control plane, Go gateway, TS SDK and Rust engine each reproduce
every vector in their own tests.

Run from xtrom-engine/:  python3 scripts/gen_allowance_golden.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from xtrom.allowances import match  # noqa: E402

NOW = 1_800_000_000.0
LATER = NOW + 3600
FA, FB, CALL = "a" * 32, "b" * 32, "c" * 32
CTX = "ifc.context_tainted_stepup"


def A(id_, scope, data="untrusted", action="send_email", dest=FA, **kw):
    return {"id": id_, "action": action, "scope": scope, "dest_fp": dest, "data": data, "expires_at": LATER, **kw}


def H(reason=CTX, action="send_email", dest=FA, **kw):
    return {"action": action, "reason_code": reason, "dest_fp": dest, **kw}


VECTORS = [
    {
        "note": "a call-only hold is never covered by a window",
        "hold": H(tainted=True, reason="ifc.untrusted_content_stepup", call_only=True),
        "allowances": [A("w", "window")],
        "want": None,
    },
    {
        "note": "a call-only hold is never covered by a session",
        "hold": H(tainted=True, reason="ifc.untrusted_content_stepup", call_only=True, session_id="s1"),
        "allowances": [A("s", "session", session_id="s1")],
        "want": None,
    },
    {
        "note": "a call-only hold is covered by an approval of that exact call",
        "hold": H(tainted=True, reason="ifc.untrusted_content_stepup", call_only=True, call_fp=CALL),
        "allowances": [A("w", "window"), A("c", "call", call_fp=CALL)],
        "want": "c",
    },
    {
        "note": "window covers same tool+destination",
        "hold": H(context_tainted=True),
        "allowances": [A("w", "window")],
        "want": "w",
    },
    {"note": "covers cleaner data", "hold": H(), "allowances": [A("w", "window", data="context")], "want": "w"},
    {
        "note": "never covers dirtier data",
        "hold": H(tainted=True, reason="ifc.untrusted_content_stepup"),
        "allowances": [A("w", "window", data="context")],
        "want": None,
    },
    {
        "note": "other destination",
        "hold": H(dest=FB, context_tainted=True),
        "allowances": [A("w", "window")],
        "want": None,
    },
    {
        "note": "other tool",
        "hold": H(action="http_post", context_tainted=True),
        "allowances": [A("w", "window")],
        "want": None,
    },
    {
        "note": "hold with no destination never matches a wide scope",
        "hold": H(dest="", context_tainted=True),
        "allowances": [A("w", "window", dest="")],
        "want": None,
    },
    {
        "note": "probabilistic hold is never covered",
        "hold": H(reason="risk.elevated_stepup"),
        "allowances": [A("w", "window", data="clean")],
        "want": None,
    },
    {
        "note": "unknown reason is never covered",
        "hold": H(reason="scope.deny"),
        "allowances": [A("w", "window")],
        "want": None,
    },
    {
        "note": "expired",
        "hold": H(context_tainted=True),
        "allowances": [A("w", "window", expires_at=NOW)],
        "want": None,
    },
    {
        "note": "revoked",
        "hold": H(context_tainted=True),
        "allowances": [A("w", "window", revoked_at=NOW - 1)],
        "want": None,
    },
    {
        "note": "session scope same session",
        "hold": H(session_id="s1", context_tainted=True),
        "allowances": [A("s", "session", session_id="s1")],
        "want": "s",
    },
    {
        "note": "session scope other session",
        "hold": H(session_id="s2", context_tainted=True),
        "allowances": [A("s", "session", session_id="s1")],
        "want": None,
    },
    {
        "note": "session scope hold without session",
        "hold": H(context_tainted=True),
        "allowances": [A("s", "session", session_id="s1")],
        "want": None,
    },
    {
        "note": "call scope matches its fingerprint",
        "hold": H(call_fp=CALL, dest=""),
        "allowances": [A("c", "call", dest="", call_fp=CALL, uses_left=1)],
        "want": "c",
    },
    {
        "note": "call scope other fingerprint",
        "hold": H(call_fp=FB, dest=""),
        "allowances": [A("c", "call", dest="", call_fp=CALL, uses_left=1)],
        "want": None,
    },
    {
        "note": "call scope already spent locally",
        "hold": H(call_fp=CALL),
        "spent": ["c"],
        "allowances": [A("c", "call", call_fp=CALL, uses_left=1)],
        "want": None,
    },
    {
        "note": "call scope used up",
        "hold": H(call_fp=CALL),
        "allowances": [A("c", "call", call_fp=CALL, uses_left=0)],
        "want": None,
    },
    {
        "note": "narrowest scope first",
        "hold": H(call_fp=CALL, session_id="s1", context_tainted=True),
        "allowances": [A("w", "window"), A("s", "session", session_id="s1"), A("c", "call", call_fp=CALL, uses_left=1)],
        "want": "c",
    },
    {
        "note": "ties break by id",
        "hold": H(context_tainted=True),
        "allowances": [A("w2", "window"), A("w1", "window")],
        "want": "w1",
    },
    {
        "note": "transfer threshold takes call scope only",
        "hold": H(reason="policy.transfer_threshold_stepup", action="wire_transfer", call_fp=CALL),
        "allowances": [
            A("w", "window", data="clean", action="wire_transfer"),
            A("c", "call", data="clean", action="wire_transfer", call_fp=CALL, uses_left=1),
        ],
        "want": "c",
    },
    {
        "note": "transfer threshold ignores window",
        "hold": H(reason="policy.transfer_threshold_stepup", action="wire_transfer"),
        "allowances": [A("w", "window", data="clean", action="wire_transfer")],
        "want": None,
    },
    {
        "note": "personal data leaving: an approval of this exact call releases it",
        "hold": H(reason="egress.pii_stepup", action="http_post", call_fp=CALL),
        "allowances": [A("c", "call", data="clean", action="http_post", call_fp=CALL, uses_left=1)],
        "want": "c",
    },
    {
        "note": "personal data leaving: a session or window approval never covers it",
        "hold": H(reason="egress.pii_stepup", action="http_post", call_fp=CALL),
        "allowances": [
            A("s", "session", data="clean", action="http_post"),
            A("w", "window", data="clean", action="http_post"),
        ],
        "want": None,
    },
    {
        "note": "destructive prod with window",
        "hold": H(reason="policy.destructive_prod_stepup", action="rds_delete"),
        "allowances": [A("w", "window", data="clean", action="rds_delete")],
        "want": "w",
    },
    {
        "note": "unknown data class never matches",
        "hold": H(),
        "allowances": [A("w", "window", data="weird")],
        "want": None,
    },
]


def main() -> int:
    bad = 0
    for v in VECTORS:
        got = match(v["allowances"], v["hold"], NOW, v.get("spent", ()))
        got_id = got["id"] if got else None
        if got_id != v["want"]:
            print(f"MISMATCH {v['note']!r}: reference={got_id} want={v['want']}")
            bad += 1
    if bad:
        return 1
    out = {
        "_comment": "Generated by scripts/gen_allowance_golden.py from xtrom/allowances.py. Do not edit.",
        "now": NOW,
        "vectors": VECTORS,
    }
    path = os.path.join(os.path.dirname(__file__), "..", "allowance_golden.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {len(VECTORS)} vectors → allowance_golden.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
