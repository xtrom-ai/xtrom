"""What an agent should do after a value-lineage refusal (docs/design/VALUE-LINEAGE.md, "The remedy").

`steer_for(decision)` turns Decision.steer into the fixed remedies and one instruction the agent reads as the tool
result, so it can recover without a person. The words live in steer.json (the TypeScript SDK and the gateway carry
copies that tests keep equal). Never includes a value: only the argument's name and the tool's.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any


@lru_cache(maxsize=1)
def _table() -> dict[str, Any]:
    with open(os.path.join(os.path.dirname(__file__), "steer.json"), encoding="utf-8") as f:
        return dict(json.load(f)["steer"])


def _clean(name: Any, fallback: str) -> str:
    """A name as it may be echoed to the agent: letters, digits, _ . - only, at most 64. It comes from the model's own
    tool call, so it must not carry text back."""
    n = "".join(c for c in str(name or "") if c.isascii() and (c.isalnum() or c in "_.-"))[:64]
    return n or fallback


def sentence(text: str) -> str:
    """`text` ending in a full stop (or the stop it already has)."""
    t = str(text).rstrip(" ")
    return t if t.endswith((".", "!", "?", ")")) else t + "."


def steer_for(decision: Any) -> dict[str, Any] | None:
    """{"steer", "remedies", "next_step"} for a decision a value-lineage rule refused, else None."""
    key = str(getattr(decision, "steer", "") or "")
    entry = _table().get(key)
    if not entry:
        return None
    text = str(entry["next_step"]).replace("{arg}", _clean(getattr(decision, "arg", ""), "this argument"))
    text = text.replace("{action}", _clean(getattr(decision, "action", ""), "this action"))
    return {"steer": key, "remedies": list(entry["remedies"]), "next_step": text}
