"""What the local CLI tells a person (docs/design/PUBLIC-INSTALL.md): the install summary, `xtrom status` and
`xtrom log` in words. Pure functions over the local audit log and status rows, so they are tested without a home
directory. The audit log holds metadata only (time, coding agent, tool name, verdict, reason code, untrusted-source
hostnames), never arguments, commands or output, so those can't be shown."""

from __future__ import annotations

import calendar
import json
import re
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import agents

_REASONS: dict[str, str] | None = None
# Tool names come from the agent or an MCP server: never let one carry terminal escape sequences to the screen.
_CONTROL_RX = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _safe(s: Any) -> str:
    return _CONTROL_RX.sub("?", str(s))


def reason_text(code: str | None) -> str:
    """The sentence for a reason code, from the engine's reason_text.json (one source with the console)."""
    global _REASONS
    if _REASONS is None:
        try:
            import xtrom  # the engine package ships the wording beside its code

            _REASONS = json.loads((Path(xtrom.__file__).parent / "reason_text.json").read_text())["reasons"]
        except Exception:
            _REASONS = {}
    c = str(code or "").strip()
    if not c:
        return ""
    return _REASONS.get(c) or (
        c.replace(".", " ").replace("_", " ")[:1].upper() + c.replace(".", " ").replace("_", " ")[1:]
    )


_SINCE_RX = re.compile(r"^(\d{1,5})([mhd])$")


def parse_since(spec: str | None) -> float | None:
    """'30m', '2h', '7d' → seconds; None or '' → no limit. Anything else raises ValueError."""
    if not spec:
        return None
    m = _SINCE_RX.match(spec.strip().lower())
    if not m:
        raise ValueError(f"--since takes a number and m, h or d (e.g. 30m, 2h, 7d), not {spec!r}")
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _epoch(ts: Any) -> float | None:
    """The audit log's UTC timestamp ("2026-11-26T10:25:01Z") as epoch seconds."""
    try:
        return float(calendar.timegm(time.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return None


def read_audit(
    path: Path,
    *,
    since_s: float | None = None,
    include_allowed: bool = False,
    limit: int = 50,
    now: float | None = None,
) -> list[dict]:
    """Newest-first decisions from the local audit log. Without include_allowed, only what was stopped, held
    or would have been (monitor). A line that isn't a decision is skipped, never fatal."""
    now = time.time() if now is None else now
    rows: list[dict] = []
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return []
    for line in reversed(lines):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict) or "verdict" not in d:
            continue
        t = _epoch(d.get("ts"))
        if since_s is not None and (t is None or now - t > since_s):
            continue
        if not include_allowed and d.get("verdict") == "ALLOW":
            continue
        rows.append(d)
        if len(rows) >= limit:
            break
    return rows


def _verdict_word(d: dict) -> str:
    v, monitor = d.get("verdict"), d.get("mode") == "monitor"
    if v == "BLOCK":
        return "Would block" if monitor else "Blocked"
    if v == "STEP_UP":
        return "Would ask" if monitor else "Asked you"
    return "Allowed"


def _agent_label(client: Any) -> str:
    c = str(client or "")
    a = agents.AGENTS.get(agents.ALIASES.get(c, c))  # hooks record e.g. "claude-code"
    return a.label if a else (_safe(client)[:40] if client else "Unknown agent")


def _clock(ts: Any, now: float) -> str:
    t = _epoch(ts)
    if t is None:
        return "—"
    lt = time.localtime(t)
    same_day = time.strftime("%Y-%m-%d", lt) == time.strftime("%Y-%m-%d", time.localtime(now))
    return time.strftime("%H:%M:%S" if same_day else "%b %d %H:%M", lt)


def log_lines(rows: Iterable[dict], *, now: float | None = None, include_allowed: bool = False) -> list[str]:
    now = time.time() if now is None else now
    rows = list(rows)
    if not rows:
        return [
            "Nothing yet."
            if include_allowed
            else "Nothing stopped yet. `xtrom log --all` shows everything Xtrom decided."
        ]
    width = max(len(_agent_label(d.get("client"))) for d in rows)
    tool_w = min(24, max(len(_safe(d.get("tool_name") or "—")) for d in rows))
    out = []
    for d in rows:
        tool = _safe(d.get("tool_name") or "—")[:tool_w]
        out.append(
            f"{_clock(d.get('ts'), now):<12} {_agent_label(d.get('client')):<{width}}  {tool:<{tool_w}}  "
            f"{_verdict_word(d):<11} {_safe(reason_text(d.get('reason_code')))}"
        )
    return out


def status_lines(rows: Iterable[dict], *, mode: str = "enforce") -> list[str]:
    rows = list(rows)
    if not rows:
        return ["No coding agents found on this machine. `xtrom install --agent all` sets up every one Xtrom supports."]
    width = max(len(r.get("label") or r.get("agent") or "") for r in rows)
    out = []
    for r in rows:
        name = (r.get("label") or r.get("agent") or "").ljust(width)
        if not r.get("installed"):
            out.append(f"{name}  not protected · `xtrom install --agent {r.get('agent')}`")
        elif not r.get("runtime_ok"):
            out.append(f"{name}  broken: the hook script is missing · run `xtrom install` again")
        else:
            how = "monitoring (records, never blocks)" if mode == "monitor" else "enforcing"
            where = "reporting to your Xtrom console" if r.get("reporting") else "local only, nothing sent"
            out.append(f"{name}  protected · {how} · {where}")
    return out


def install_summary(labels: list[str], *, reporting: bool, monitor: bool, cmd: str = "xtrom") -> list[str]:
    lines = [f"Xtrom is protecting: {', '.join(labels)}."]
    lines.append(
        "Decisions are made on this machine; metadata goes to your Xtrom console."
        if reporting
        else "Decisions are made on this machine. Nothing is sent anywhere; no account needed."
    )
    if monitor:
        lines.append("Monitor mode: risky calls are recorded, not blocked. Re-run without --monitor to enforce.")
    lines += [
        "",
        f"  {cmd} log         what Xtrom stopped (--all for everything)",
        f"  {cmd} status      what's protected",
        f"  {cmd} connect     report to your team's Xtrom console"
        if not reporting
        else f"  {cmd} connect --off   stop reporting",
    ]
    return lines
