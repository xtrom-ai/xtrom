"""A short fingerprint of the policy an SDK enforces, reported in its heartbeat (policy_fingerprint).

An SDK's policy lives in code and usually has no version, so the fleet couldn't tell which policy an instance runs or
spot two instances of one agent running different ones. The fingerprint is a SHA-256 of the decision settings,
canonicalised (sets sorted, enums as their values), so the same policy gives the same fingerprint in every process.

Secret material never goes in: `secret_fingerprints` and the `version` label are left out, and only the listed decision
settings are read. It is comparable between instances of the same SDK (the TypeScript SDK fills defaults differently).
Never raises: a policy that can't be read gives "".
"""

from __future__ import annotations

import enum
import hashlib
import json
from typing import Any

# The decision settings, by their Policy field names. Never secret_fingerprints, never version.
FIELDS = (
    "capabilities",
    "allowlist_hosts",
    "env",
    "sensitivity",
    "fail_closed",
    "context_taint_exempt",
    "untrusted_content_stepup",
    "destination_args",
    "known_destinations",
    "memory_write_actions",
    "memory_read_actions",
    "memory_unknown",
    "transfer_stepup_threshold",
    "destructive_actions",
    "financial_actions",
    "amount_args",
    "threshold_currency",
    "pii_egress",
    "directory_tools",
    "allowlisted_reads",
    "fetch_actions",
)


def _norm(v: Any) -> Any:
    if isinstance(v, enum.Enum):
        return _norm(v.value)
    if isinstance(v, (set, frozenset, list, tuple)):
        items = [_norm(x) for x in v]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True)) if isinstance(v, (set, frozenset)) else items
    if isinstance(v, dict):
        return {str(k): _norm(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return str(v)


def policy_fingerprint(policy: Any) -> str:
    """`pf_` and the first 16 hex digits of the SHA-256 of the policy's decision settings; "" if it can't be read."""
    try:
        doc = {f: _norm(getattr(policy, f, None)) for f in FIELDS}
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        return "pf_" + hashlib.sha256(raw).hexdigest()[:16]
    except Exception:  # noqa: BLE001 — reporting must never break enforcement
        return ""
