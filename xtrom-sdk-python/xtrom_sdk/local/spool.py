"""Local decision spool + detached background-shipper launcher.

A coding-agent hook is a short-lived process: it runs for one tool call and exits. A fresh remote
HTTPS round-trip (cold DNS + TLS) routinely outlives it, so posting inline either blocks the tool
call or gets killed mid-flight when the process exits. Delivery is therefore DECOUPLED from the hook:

  • the hook calls `spool_event()` — a few-millisecond local write of ONE metadata event to its own
    file under the local spool dir (never blocks, never touches the network), then
  • `ensure_shipper()` makes sure a single detached `shipper` process is running; the shipper drains
    the spool to the control plane with retry/backoff + liveness heartbeats, on its own lifetime.

The spool is durable across hook-process exits and reboots: an undelivered event stays on disk until
a shipper confirms delivery. It lives under the same tamper-protected local home as the rest of the
hook (see `state.paths`), so an injected instruction can't read or rewrite it. Cross-platform: POSIX
uses `start_new_session`, Windows uses DETACHED_PROCESS so the shipper outlives the agent that spawned it.

Delivery accounting: every spooled event gets this install's `stream` id and a `seq`. Hook processes
are short-lived and run concurrently, so the count lives on disk — each event appends one byte to
`seq.log` and takes the resulting size as its seq; an event that couldn't be spooled (or that the
control plane rejected) appends to `dropped.log`. The shipper's heartbeat reports both sizes plus the
files still waiting, so the control plane can tell decisions that never arrived from ones still queued
or shed — including spool files deleted before they were shipped.

Kept out of the determinism scan for the same reason as reporter.py / state.py: this is telemetry
I/O, never the enforcement verdict.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

from .state import LocalPaths, _ensure_private_dirs, dev_overrides

SPOOL_DIRNAME = "spool"
LOCK_NAME = "shipper.lock"
# Backpressure bound: match the reporter's in-memory queue. Past this the hook drops (enforcement
# first — a telemetry backlog must never wedge the agent); the shipper reports the loss via `dropped`.
MAX_SPOOL_FILES = 10_000
# A lock whose mtime is older than this is assumed dead (crashed shipper) and may be stolen. The live
# shipper touches it every loop (< 1s), so this only trips on an actual crash/kill.
LOCK_STALE_S = 120.0
_SAFE_HOST = re.compile(r"[^A-Za-z0-9._-]")


def spool_dir(p: LocalPaths) -> Path:
    return p.base / SPOOL_DIRNAME


def lock_path(p: LocalPaths) -> Path:
    return p.base / LOCK_NAME


def _ensure_spool(p: LocalPaths) -> Path:
    _ensure_private_dirs(p)
    d = spool_dir(p)
    d.mkdir(parents=True, exist_ok=True)
    try:
        d.chmod(0o700)
    except OSError:
        pass
    return d


def spool_files(p: LocalPaths) -> list[Path]:
    """Spooled events oldest-first. Names begin with a zero-padded epoch-ms so lexical == chronological."""
    try:
        return sorted(f for f in spool_dir(p).glob("*.json") if f.is_file())
    except OSError:
        return []


SEQ_LOG = "seq.log"
DROPPED_LOG = "dropped.log"
STREAM_FILE = "stream"


def _append(path: Path, n: int = 1) -> int:
    """Append n bytes and return the file's size right after OUR write (O_APPEND: concurrent writers
    never overwrite each other, and our fd's offset is past our own bytes)."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, b"." * n)
        return os.lseek(fd, 0, os.SEEK_CUR)
    finally:
        os.close(fd)


def stream_id(p: LocalPaths) -> str:
    """This install's delivery-accounting stream (created once; concurrent creators agree)."""
    f = p.base / STREAM_FILE
    try:
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, uuid.uuid4().hex[:16].encode())
        finally:
            os.close(fd)
    except FileExistsError:
        pass
    v = f.read_text().strip()
    return v if re.fullmatch(r"[a-f0-9]{16,32}", v) else ""


def record_dropped(p: LocalPaths, n: int = 1) -> None:
    """Count events that will never reach the control plane (shed or rejected). Never raises."""
    if n <= 0:
        return
    try:
        _append(p.base / DROPPED_LOG, n)
    except Exception:  # noqa: S110 — counting drops is best-effort: the event is already dropped
        pass


def ledger(p: LocalPaths) -> dict:
    """Heartbeat accounting: {stream, last_seq, dropped_total, pending}, or {} if unavailable."""
    try:
        s = stream_id(p)
        if not s:
            return {}
        size = lambda name: (p.base / name).stat().st_size if (p.base / name).exists() else 0  # noqa: E731
        return {
            "stream": s,
            "last_seq": size(SEQ_LOG),
            "dropped_total": size(DROPPED_LOG),
            "pending": len(spool_files(p)),
        }
    except Exception:
        return {}


def spool_event(p: LocalPaths, event: dict, now: float | None = None) -> bool:
    """Write ONE metadata event to its own spool file (atomic, 0600). Returns False (dropped) if the
    spool is at its bound — never blocks and never raises into the hook's decision path."""
    numbered = False
    try:
        d = _ensure_spool(p)
        # Number the event first, so even one that is shed below is accounted for.
        s = stream_id(p)
        if s:
            event = {**event, "stream": s, "seq": _append(p.base / SEQ_LOG)}
            numbered = True
        # Count is cheap for the bound we keep; over the cap we drop-newest (the hook stays fast).
        if sum(1 for _ in d.glob("*.json")) >= MAX_SPOOL_FILES:
            if numbered:
                record_dropped(p)
            return False
        ts_ms = int((now if now is not None else time.time()) * 1000)
        name = f"{ts_ms:015d}-{os.getpid()}-{uuid.uuid4().hex[:8]}.json"
        final = d / name
        tmp = final.with_name(name + ".new")
        tmp.write_text(json.dumps(event, sort_keys=True))
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, final)
        return True
    except Exception:
        if numbered:
            record_dropped(p)
        return False


def shipper_running(p: LocalPaths, now: float | None = None) -> bool:
    """True if a lock exists and is fresh (a live shipper is draining). A stale lock (crashed shipper)
    reads as not-running so `ensure_shipper` will respawn — the shipper's own lock steal makes this safe."""
    try:
        age = (now if now is not None else time.time()) - lock_path(p).stat().st_mtime
    except OSError:
        return False
    return age < LOCK_STALE_S


def ensure_shipper(p: LocalPaths) -> None:
    """Spawn a detached shipper unless one is already running. Fully best-effort: a failure here just
    means delivery waits for the next hook call. Double-spawn is harmless — the second shipper fails to
    acquire the single-instance lock and exits immediately."""
    try:
        if shipper_running(p):
            return
        if os.environ.get("XTROM_SHIPPER_DISABLE") and dev_overrides():  # tests / debugging only
            return
        kwargs: dict = dict(
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            cwd=str(p.base),
        )
        if os.name == "nt":
            # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP — the shipper outlives the agent, no console.
            kwargs["creationflags"] = 0x00000008 | 0x00000200
        else:
            kwargs["start_new_session"] = True  # new session: survives the hook process group exiting
        # PYTHONSAFEPATH stops `-m` from prepending cwd/script-dir to sys.path, so a stray `xtrom_sdk`
        # in the working directory can never shadow the installed package (the shipper always runs OUR
        # code). The package is on sys.path via its install, so this only removes the unsafe prepend.
        env = {**os.environ, "PYTHONSAFEPATH": "1"}
        subprocess.Popen(  # noqa: S603 — starts this SDK's own shipper with sys.executable
            [os.path.abspath(sys.executable), "-m", "xtrom_sdk.local.shipper", "--home", str(p.base)], env=env, **kwargs
        )
    except Exception:  # noqa: S110 — no shipper starts now; the next hook call tries again
        pass


def instance_id(base: os.PathLike[str] | str | None = None) -> str:
    """STABLE per-install heartbeat id — ONE logical enforcement point per machine/install, NOT per
    shipper process. The shipper is single-instance (lock-guarded), so a restarted shipper must reuse
    the same identity; a pid+random id made a single agent show up as many churning "stale" points in
    the console's fleet health (one per burst of activity). Keyed on host + the local-home path so two
    distinct installs on one host stay distinct. Canary cohorting uses stable_id() separately."""
    try:
        host = _SAFE_HOST.sub("-", socket.gethostname() or "")[:40] or "sdk"
    except Exception:
        host = "sdk"
    try:
        home = (
            str(base)
            if base is not None
            else ((os.environ.get("XTROM_LOCAL_HOME") if dev_overrides() else None) or host)
        )
    except Exception:
        home = host
    suffix = hashlib.sha256(f"{host}|{home}".encode()).hexdigest()[:8]
    return f"{host}-{suffix}"[:64]


def stable_id() -> str:
    """A STABLE per-machine id for canary cohorting (unlike instance_id, no pid/rand) — so an agent
    stays in or out of a rollout cohort across runs."""
    try:
        return socket.gethostname() or "sdk"
    except Exception:
        return "sdk"
