"""The workspace mode, as an agent applies it (docs/design/WORKSPACE-MODE.md in the Xtrom repo).

The control plane returns `workspace_mode: {mode, expires_at}` on every ingest response. The workspace
wins over the local mode (install config, `Session(mode=…)`, `XTROM_MODE`) in both directions, with one
fail-safe rule: monitor loosens only while it is fresh and unexpired. Enforce, once heard, sticks.

Pure: the caller passes `now` (a session its injected clock, the hook local/state.py), so this module
reads no clock, like the rest of the enforcement path.
"""

from __future__ import annotations

import calendar
import re
import time

FRESH_S = 15 * 60  # monitor heard longer ago than this no longer loosens anything
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _held(raw) -> dict:
    """{agent: {"mode": "block"|"hold", "until": epoch|None}} from a held_agents list (malformed rows dropped)."""
    out = {}
    for h in raw if isinstance(raw, list) else []:
        if isinstance(h, dict) and isinstance(h.get("agent"), str) and h.get("mode") in ("block", "hold"):
            until = h.get("until")
            out[h["agent"]] = {"mode": h["mode"], "until": until if isinstance(until, int) else None}
    return out


def parse(payload, verifier=None) -> dict | None:
    """A validated {mode, expires_at, held?} from a response body, or None. Monitor needs a well-formed expiry.
    With a verifier (xtrom_sdk.directive), the mode and the held agents come only from the signed directive;
    without a valid one the answer is enforce, and `held` is absent so the agents held before stay held.
    `held` (design/CONTAINMENT-ENFORCEMENT.md): the agents this workspace has quarantined or put on hold.
    `stopped` (design/STOP-ALL-AGENTS.md): True while every agent is stopped, absent otherwise; an answer without
    `held` wasn't accepted and says nothing about it (see `carry`)."""
    held, stopped = None, False
    if verifier is not None:
        d = verifier.verify(payload.get("directive") if isinstance(payload, dict) else None)
        if d is None:
            return {"mode": "enforce", "expires_at": None}
        held, stopped = _held(d.get("held_agents")), d.get("stop_all") is True
        payload = {"workspace_mode": d.get("workspace_mode")}
    elif isinstance(payload, dict):
        held, stopped = _held(payload.get("held_agents")), payload.get("stop_all") is True
    wm = payload.get("workspace_mode") if isinstance(payload, dict) else None
    exp = wm.get("expires_at") if isinstance(wm, dict) else None
    if (
        not isinstance(wm, dict)
        or wm.get("mode") not in ("enforce", "monitor")
        or (wm["mode"] == "monitor" and not (isinstance(exp, str) and _ISO.match(exp)))
    ):
        if not stopped:
            return None
        wm = {"mode": "enforce"}  # a stop holds whatever the answer says about the mode
    out = {"mode": wm["mode"], "expires_at": exp if wm["mode"] == "monitor" else None}
    if held is not None:
        out["held"] = held
    if stopped:
        out["stopped"] = True
    return out


def carry(wm: dict, prev: dict | None) -> dict:
    """`wm` with the holds and the stop of `prev` where `wm` says nothing about them: an answer that didn't verify
    never releases an agent."""
    if "held" in wm or not prev:
        return wm
    return {**{k: prev[k] for k in ("held", "stopped") if k in prev}, **wm}


def held_as(wm: dict | None, identity: str, now: float) -> str:
    """How the workspace holds `identity`: "stopped" (every agent is), "block", "hold" (until its end) or ""."""
    if (wm or {}).get("stopped") is True:
        return "stopped"
    h = ((wm or {}).get("held") or {}).get(identity)
    if not h:
        return ""
    if h["mode"] == "hold" and h.get("until") is not None and now >= h["until"]:
        return ""
    return h["mode"]


def _epoch(s: str) -> float:
    return float(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")))


def resolve(local_mode: str, wm: dict | None, received_at: float | None, now: float) -> tuple[str, str]:
    """(mode, source). source: local (never heard from the workspace) | workspace | workspace_stale (a
    monitor that is too old or past its expiry, so enforce)."""
    if not isinstance(wm, dict) or wm.get("mode") not in ("enforce", "monitor"):
        return local_mode, "local"
    if wm["mode"] == "enforce" or wm.get("stopped") is True:  # a stop is never a would-block
        return "enforce", "workspace"
    try:
        fresh = received_at is not None and now - float(received_at) <= FRESH_S
        live = now < _epoch(str(wm.get("expires_at")))
    except (TypeError, ValueError):
        fresh = live = False
    return ("monitor", "workspace") if fresh and live else ("enforce", "workspace_stale")
