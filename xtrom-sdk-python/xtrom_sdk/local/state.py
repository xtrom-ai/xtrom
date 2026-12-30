"""Session-state store for the local coding-agent hook.

This is session-taint I/O + housekeeping, NOT the enforcement decision. It persists the set of
untrusted origins seen in a session (so a later sink call can be judged context-tainted), stamps an
`updated_at` for TTL expiry, and garbage-collects stale session files. The verdict itself is computed
in hook.decide()/tamper_check() — pure functions that never read this module's wall-clock.

Kept separate from hook.py for the same reason reporter.py is: the wall-clock here is a persistence
timestamp + a TTL deadline, it can never change or even observe a verdict's computation, so it is out
of scope for the determinism scan (scripts/check_invariants.py excludes this file, exactly like the
decision reporter). hook.py — the real decision path — stays fully scanned.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

STATE_TTL_SECONDS = 7 * 24 * 60 * 60
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.-]")


@dataclass
class LocalPaths:
    base: Path
    sessions: Path
    audit: Path
    config: Path


# Environment overrides that could weaken or relocate protection (XTROM_LOCAL_HOME, XTROM_MODE=monitor,
# XTROM_SHIPPER_DISABLE) are honored ONLY with this explicit developer flag. The agent runs inside the
# trust boundary and can shape its own environment (shell profiles, agent settings), so the 0600 config
# under ~/.xtrom is authoritative; an env var may only make enforcement stricter.
DEV_OVERRIDES_ENV = "XTROM_DEV_OVERRIDES"


def dev_overrides() -> bool:
    return os.environ.get(DEV_OVERRIDES_ENV, "").strip() == "1"


def _base_dir(home: Path | None = None) -> Path:
    override = os.environ.get("XTROM_LOCAL_HOME")
    if override and dev_overrides():
        return Path(override).expanduser()
    root = home if home is not None else Path.home()
    return root / ".xtrom" / "local"


WORKSPACE_FILE = "workspace.json"  # the workspace mode the shipper last heard (0600, beside the config)


def write_workspace_mode(base: Path, wm: dict, now: float | None = None) -> None:
    """Persist the workspace mode from an ingest answer for the hook to apply. Atomic and private; the hook's
    tamper guard keeps the agent out of ~/.xtrom, as it does for the config (which can already set monitor).
    A stop is kept when `wm` says nothing about it: an answer that didn't verify."""
    stop = wm.get("stopped") if "held" in wm else stopped(base / "config.json")
    try:
        tmp = base / (WORKSPACE_FILE + ".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "mode": wm.get("mode"),
                    "expires_at": wm.get("expires_at"),
                    "received_at": time.time() if now is None else now,
                    **({"stopped": True} if stop is True else {}),
                }
            )
        )
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(base / WORKSPACE_FILE)
    except OSError:
        pass


def forget_stop(base: Path) -> None:
    """Drop a stop when the install disconnects from its workspace: nothing could release it afterwards."""
    file = base / WORKSPACE_FILE
    try:
        raw = json.loads(file.read_text())
        if raw.pop("stopped", None) is not None:
            tmp = base / (WORKSPACE_FILE + ".tmp")
            tmp.write_text(json.dumps(raw))
            tmp.chmod(0o600)
            os.replace(tmp, file)
    except (OSError, ValueError, AttributeError):
        pass


def stopped(config_path: Path) -> bool:
    """Whether the workspace stopped every agent, as last heard. Never stale: only a later answer releases it."""
    try:
        return json.loads((config_path.parent / WORKSPACE_FILE).read_text()).get("stopped") is True
    except Exception:
        return False


def _workspace_mode(config_path: Path, now: float | None) -> tuple[str, str] | None:
    """The workspace decision, or None when this install has never heard one."""
    from ..workspace import parse, resolve

    try:
        raw = json.loads((config_path.parent / WORKSPACE_FILE).read_text())
    except Exception:
        return None
    wm = parse({"workspace_mode": raw}) if isinstance(raw, dict) else None
    if wm is None:
        return None
    wm["stopped"] = raw.get("stopped") is True
    return resolve("enforce", wm, raw.get("received_at"), time.time() if now is None else now)


def resolve_mode(config_path: Path, now: float | None = None) -> tuple[str, str]:
    """(mode, source) the hook enforces in. The workspace mode wins when this install has heard one (source
    workspace, or workspace_stale for a monitor too old or past its end → enforce). Otherwise the config
    decides; XTROM_MODE=enforce can tighten it, and XTROM_MODE=monitor counts only under
    XTROM_DEV_OVERRIDES=1. source is one of config | default | env (tightened) | dev_override (loosened by
    the dev flag) | env_ignored (a loosening attempt that was refused — a tamper signal surfaced on the
    heartbeat)."""
    ws = _workspace_mode(config_path, now)
    if ws is not None:
        return ws
    cfg_mode = None
    try:
        m = str(json.loads(config_path.read_text()).get("mode", "")).lower()
        cfg_mode = m if m in ("monitor", "enforce") else None
    except Exception:  # noqa: S110 — no readable config: the default mode applies
        pass
    env = os.environ.get("XTROM_MODE", "").strip().lower()
    if env == "enforce" and cfg_mode != "enforce":
        return "enforce", "env"
    if env == "monitor" and cfg_mode != "monitor":
        if dev_overrides():
            return "monitor", "dev_override"
        return cfg_mode or "enforce", "env_ignored"
    return cfg_mode or "enforce", "config" if cfg_mode else "default"


def strict(config_path: Path) -> bool:
    """Strict mode (managed fleets): a hook that can't decide blocks the call instead of letting
    it run. On with `xtrom install --strict` (config) or XTROM_HOOK_STRICT=1; the environment can only turn it on."""
    if os.environ.get("XTROM_HOOK_STRICT", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        return json.loads(config_path.read_text()).get("strict") is True
    except Exception:
        return False


def paths(home: Path | None = None) -> LocalPaths:
    base = _base_dir(home)
    return LocalPaths(base=base, sessions=base / "sessions", audit=base / "audit.jsonl", config=base / "config.json")


def _ensure_private_dirs(p: LocalPaths) -> None:
    p.sessions.mkdir(parents=True, exist_ok=True)
    try:
        p.base.chmod(0o700)
        p.sessions.chmod(0o700)
    except OSError:
        pass


def _session_key(session_id: str) -> str:
    import hashlib

    clean = _SAFE_ID.sub("-", session_id or "unknown")[:80].strip(".-") or "unknown"
    digest = hashlib.sha256((session_id or "unknown").encode()).hexdigest()[:12]
    return f"{clean}-{digest}.json"


def _state_path(session_id: str, p: LocalPaths) -> Path:
    return p.sessions / _session_key(session_id)


def cleanup_stale(p: LocalPaths, now: float | None = None) -> None:
    now = now or time.time()
    if not p.sessions.exists():
        return
    for child in p.sessions.glob("*.json"):
        try:
            if now - child.stat().st_mtime > STATE_TTL_SECONDS:
                child.unlink()
        except OSError:
            continue


def claim_root(session_id: str, folder: str, p: LocalPaths) -> str:
    """The session's project folder: the first `folder` any of its calls claims (a call that names none claims
    nothing, and gets `folder` back if none is claimed yet). Linking a finished file into place either makes it the
    session's or fails because another call's is there, so concurrent calls agree on one."""
    _ensure_private_dirs(p)
    path = p.sessions / _session_key(session_id).replace(".json", ".root.json")
    if not folder.strip():
        if not path.exists():
            return folder
    else:
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{time.monotonic_ns()}.new")
        try:
            tmp.write_text(json.dumps({"root": folder}))
            tmp.chmod(0o600)
            os.link(tmp, path)
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    root = json.loads(path.read_text()).get("root")
    os.utime(path)  # kept as long as the session is: cleanup_stale goes by when a file was last used
    if not isinstance(root, str) or not root:
        raise ValueError("no project folder")
    return root


def load_state(session_id: str, p: LocalPaths) -> tuple[dict[str, Any], bool]:
    _ensure_private_dirs(p)
    cleanup_stale(p)
    path = _state_path(session_id, p)
    if not path.exists():
        return {"session_id": session_id, "origins": [], "updated_at": time.time()}, True
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("state is not an object")
        origins = data.get("origins", [])
        if not isinstance(origins, list) or any(not isinstance(x, str) for x in origins):
            raise ValueError("invalid origins")
        data["origins"] = origins[:64]
        return data, True
    except Exception:
        return {"session_id": session_id, "origins": [], "updated_at": time.time(), "corrupt": True}, False


def save_state(session_id: str, state: dict[str, Any], p: LocalPaths) -> None:
    _ensure_private_dirs(p)
    state["updated_at"] = time.time()
    path = _state_path(session_id, p)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(json.dumps(state, sort_keys=True))
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass
