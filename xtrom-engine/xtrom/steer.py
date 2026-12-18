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


def steer_for(decision: Any) -> dict[str, Any] | None:
    """{"steer", "remedies", "next_step"} for a decision a value-lineage rule refused, else None."""
    key = str(getattr(decision, "steer", "") or "")
    entry = _table().get(key)
    if not entry:
        return None
    text = str(entry["next_step"]).replace("{arg}", str(getattr(decision, "arg", "") or "this argument"))
    text = text.replace("{action}", str(getattr(decision, "action", "") or "this action"))
    return {"steer": key, "remedies": list(entry["remedies"]), "next_step": text}
