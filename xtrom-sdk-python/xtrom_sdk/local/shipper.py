"""Background decision shipper — drains the local spool to the control plane.

Spawned detached by the coding-agent hook (see spool.ensure_shipper), it outlives any single
short-lived hook process. Exactly one runs per machine at a time (single-instance lock); it:

  1. acquires the lock (a fresh lock ⇒ another shipper is draining, so exit),
  2. drains spooled events in batches via reporter.post_events — the SAME delivery path as the
     in-process SDK, so classification/retry/backoff are identical,
  3. deletes a spool file ONLY after the control plane accepts (OK) or definitively rejects it; a
     transient failure KEEPS the file (durable — redelivered next run), an auth failure stops,
  4. emits a liveness heartbeat every interval so the console's Enforcement-health screen can tell
     "no attacks" from "enforcement stopped" — the per-call hook never could (it had no long life),
  5. idle-exits after a quiet grace period, releasing the lock.

Entry point: ``python -m xtrom_sdk.local.shipper``. Never raises out of run(): a background telemetry
drainer must never crash loudly on a developer's machine.
"""

from __future__ import annotations

import json
import os
import sys
import time

from ..reporter import _OK, _PAUSE, _REJECT, BACKOFF_MAX_S, BACKOFF_MIN_S, INGEST_PATH, post_events, require_secure_url
from . import spool as _spool
from .state import paths, resolve_mode, stopped, write_workspace_mode

BATCH = 50  # events per POST (the edge caps a request; stay well under it)
POLL_S = 1.0  # how often to re-scan the spool when it's empty
IDLE_EXIT_S = 30.0  # exit (release the lock) after this long with nothing to ship
HEARTBEAT_INTERVAL_S = 60
MAX_RETRIES = 6  # consecutive transient failures before giving up this run (files kept)
HEARTBEAT_MAX_IDENTITIES = 200
MEDIATOR = "sdk-py"


def _creds(p) -> tuple[str | None, str | None]:
    """Reporting URL + token: env first (CI), else the 0600 config written by `xtrom install`."""
    url = os.environ.get("XTROM_CONTROL_PLANE_URL")
    token = os.environ.get("XTROM_TOKEN")
    if url and token:
        return url, token
    try:
        cfg = json.loads(p.config.read_text())
        if isinstance(cfg, dict):
            return url or cfg.get("control_plane_url"), token or cfg.get("token")
    except Exception:  # noqa: S110 — no readable config: use only the arguments given
        pass
    return url, token


def _acquire_lock(p, now: float) -> bool:
    """Single-instance guard. O_CREAT|O_EXCL so only one creator wins; a stale lock (older than
    LOCK_STALE_S ⇒ crashed shipper) is stolen. Returns False when a live shipper already holds it."""
    _spool._ensure_private_dirs(p)
    lp = _spool.lock_path(p)
    for _ in range(2):
        try:
            fd = os.open(lp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                age = now - lp.stat().st_mtime
            except OSError:
                age = 1e9
            if age < _spool.LOCK_STALE_S:
                return False  # a live shipper holds it
            try:
                lp.unlink()  # steal the dead lock, then retry the exclusive create
            except OSError:
                return False
            continue
        try:
            os.write(fd, str(os.getpid()).encode())
        finally:
            os.close(fd)
        return True
    return False


def _refresh_lock(p) -> None:
    try:
        os.utime(_spool.lock_path(p), None)
    except OSError:
        pass


def _release_lock(p) -> None:
    try:
        _spool.lock_path(p).unlink()
    except OSError:
        pass


def _mode(p) -> str:
    """Report the SAME mode the hook enforces in, so the console's health view isn't misleading."""
    return resolve_mode(p.config)[0]


def _stop_seen(p) -> dict:
    return {"agents_stopped": True} if stopped(p.config) else {}  # how the console sees a stop arrive


def _heartbeat(
    instance: str,
    counts: dict,
    ids: set,
    now: float,
    mode: str,
    status: str = "",
    mode_source: str = "",
    accounting: dict | None = None,
    failed_path: str | None = None,
) -> dict:
    hb = {
        "kind": "heartbeat",
        "mediator": MEDIATOR,
        "instance_id": instance,
        "interval_s": HEARTBEAT_INTERVAL_S,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "counts": dict(counts),
        "dropped": 0,
        "mode": mode,
        **(accounting or {}),  # stream / last_seq / dropped_total / pending (see spool.ledger)
    }
    if mode_source:
        hb["mode_source"] = mode_source  # dev_override / env_ignored flag a loosening attempt
    from .. import __version__

    hb["mediator_version"] = __version__
    from .updater import readiness

    # ready | no_key | no_crypto | failed: whether this install can update itself
    hb["self_update"] = readiness(failed_path=failed_path, current=__version__)
    if ids:
        hb["identities"] = sorted(ids)[:HEARTBEAT_MAX_IDENTITIES]
    # A clean idle-exit sends status="stopped" so the console retires this (stable) point instead of
    # paging it as "enforcement stopped reporting" — going quiet is normal for an ephemeral hook.
    if status:
        hb["status"] = status
    return hb


UPDATE_FAILED_FILE = "update-failed.json"  # the last release downloaded and refused here, and when

# Size caps for self-update downloads (the directive and signed manifest are small JSON; a wheel is ~1 MB).
_MAX_DIRECTIVE = 64 * 1024
_MAX_MANIFEST = 256 * 1024
_MAX_ARTIFACT = 64 * 1024 * 1024


def _public_opener():
    """An opener for the public signed objects: https only, and a redirect may only go to https. No
    file://, ftp:// or data: handlers, and no downgrade to http on a redirect."""
    import urllib.error
    import urllib.request

    class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            from .updater import secure_url

            if not secure_url(newurl):
                raise urllib.error.HTTPError(newurl, code, "update redirect must stay on https", headers, fp)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.OpenerDirector()
    # ProxyHandler honours HTTPS_PROXY/NO_PROXY, as the default opener did: hooks behind a corporate proxy
    # must still reach the signed objects. It only routes; the URL and every redirect stay https-checked.
    for h in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPSHandler(),
        _HttpsOnlyRedirect(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.HTTPDefaultErrorHandler(),
    ):
        opener.add_handler(h)
    return opener


def _update_check(p, base_url: str, token: str) -> None:
    """Console-driven SDK self-update. INERT unless a release key is pinned in this build —
    updater.run_update_check short-circuits before any network when the pinned key is empty, so by
    default this does nothing and makes no update traffic. Never raises into the shipper."""
    try:
        from . import updater

        if not updater.pinned_keys():
            return
        import urllib.request

        from .. import __version__
        from .appliers import PipApplier

        auth = {"authorization": "Bearer " + token, "x-xtrom-api-version": "1"}

        from ..reporter import token_opener

        def _get(u: str, headers: dict, timeout: float, limit: int) -> bytes:
            # Every update URL is https on the client, whatever the directive says (updater.secure_url), and
            # so is every hop of a redirect (_public_opener). Bodies are capped: a hostile host can't make
            # the hook buffer an unbounded response.
            if not updater.secure_url(u):
                raise ValueError("update URL must be https")
            req = urllib.request.Request(u, headers=headers)  # noqa: S310 — https checked above (secure_url)
            # The token never follows a redirect; the public signed objects may (they carry no credential).
            opener = token_opener if "authorization" in headers else _public_opener()
            # nosemgrep: dynamic-urllib-use-detected -- https checked above (secure_url) and on every redirect
            with opener.open(req, timeout=timeout) as r:
                data = r.read(limit + 1)
            if len(data) > limit:
                raise ValueError("update response too large")
            return data

        directive_url = base_url.rstrip("/") + "/v1/update-directive"
        updater.run_update_check(
            MEDIATOR,
            __version__,
            fetch_directive=lambda: json.loads(_get(directive_url, auth, 10, _MAX_DIRECTIVE)),
            # The signed manifest + artifact are PUBLIC signed objects — fetched with NO token, so the
            # enrollment token is never sent to the (operator-set) pkgs host.
            fetch_text=lambda u: _get(u, {}, 15, _MAX_MANIFEST).decode("utf-8"),
            fetch_artifact=lambda u: _get(u, {}, 60, _MAX_ARTIFACT),
            applier=PipApplier(p.base).apply,
            stable_id=_spool.stable_id(),
            trust_path=str(p.base / "update-trust.json"),  # revocations + newest manifest seen
            failed_path=str(p.base / UPDATE_FAILED_FILE),  # a refused release waits a day before another try
            clock=time.time,
        )
    except Exception:  # noqa: S110 — the update check is advisory: it never stops shipping
        pass


INVENTORY_RESEND_S = 24 * 3600
INVENTORY_CHECK_S = 3600  # configs can be large (~/.claude.json): look for changes at most hourly


def _default_inventory() -> dict:
    from pathlib import Path

    from .install import hooked
    from .inventory import build_inventory

    return build_inventory(Path.home(), env=os.environ, hooked=hooked)


def _write_state(state, data: dict) -> None:
    fd = os.open(str(state) + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data))
    os.replace(str(state) + ".tmp", state)


def _send_inventory(p, full: str, token: str, instance: str, now: float, build, hear) -> None:
    """The machine's inventory (docs/design/LOCAL-INVENTORY.md), sent when it changed or a day passed. A
    refusal (an older control plane) is remembered too, so it is retried daily, not on every run. Never raises."""
    try:
        from .hook import device_label
        from .inventory import inventory_fingerprint

        state = p.base / "inventory-sent.json"
        try:
            prev = json.loads(state.read_text())
        except Exception:
            prev = {}
        checked = prev.get("checked") if isinstance(prev, dict) else None
        if isinstance(checked, (int, float)) and 0 <= now - checked < INVENTORY_CHECK_S:
            return
        inv = build()
        fp = inventory_fingerprint(inv)
        at = prev.get("at") if isinstance(prev, dict) else None
        if (
            isinstance(prev, dict)
            and prev.get("fp") == fp
            and isinstance(at, (int, float))
            and 0 <= now - at < INVENTORY_RESEND_S
        ):
            _write_state(state, {**prev, "checked": now})
            return
        from .. import __version__

        ev = {
            "kind": "local_inventory",
            "mediator": MEDIATOR,
            "mediator_version": __version__,
            "instance_id": instance,
            "machine": device_label(),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            **inv,
        }
        result, _ = post_events(full, token, [ev], on_workspace_mode=hear)
        if result in (_OK, _REJECT):
            _write_state(state, {"fp": fp, "at": now, "checked": now})
    except Exception:  # noqa: S110 — the inventory is advisory: it never breaks the shipper
        pass


def run(p=None, now=time.time, sleep=time.sleep, monotonic=time.monotonic, inventory=None) -> int:
    """Drain the spool until idle, then exit. `now`/`sleep`/`monotonic` are injectable for tests."""
    p = p or paths()
    url, token = _creds(p)
    if not url or not token:
        return 0
    try:
        full = require_secure_url(url).rstrip("/") + INGEST_PATH
    except Exception:
        return 0
    if not _acquire_lock(p, now()):
        return 0
    instance = _spool.instance_id(p.base)  # STABLE per install — one enforcement point, not one per process
    mode, mode_source = resolve_mode(p.config)

    def hear(wm: dict) -> None:
        # The workspace mode rides on every ingest answer: save it for the hook, and report what applies.
        nonlocal mode, mode_source
        write_workspace_mode(p.base, wm, now())
        mode, mode_source = resolve_mode(p.config, now())

    _update_check(p, url, token)  # inert unless a release key is pinned in this build
    _send_inventory(p, full, token, instance, now(), inventory or _default_inventory, hear)
    counts = {"allow": 0, "step_up": 0, "block": 0}
    ids: set[str] = set()
    hb_next = monotonic()  # beat promptly so even a <60s burst registers one live heartbeat
    attempt = 0
    idle = 0.0
    try:
        while idle < IDLE_EXIT_S:
            _refresh_lock(p)
            files = _spool.spool_files(p)[:BATCH]
            if files:
                events, good = [], []
                for f in files:
                    try:
                        events.append(json.loads(f.read_text()))
                        good.append(f)
                    except Exception:
                        _unlink(f)  # corrupt spool file → drop it, never wedge the queue
                        _spool.record_dropped(p)
                if not events:
                    idle = 0.0
                    continue
                result, retry_after = post_events(full, token, events, on_workspace_mode=hear)
                if result in (_OK, _REJECT):
                    for f in good:
                        _unlink(f)
                    if result == _REJECT:  # definitively refused: these never arrive
                        _spool.record_dropped(p, len(good))
                    idle = 0.0
                    attempt = 0
                    if result == _OK:
                        for ev in events:
                            v = str(ev.get("verdict") or "").lower()
                            if v in counts:
                                counts[v] += 1
                            ident = ev.get("identity")
                            if isinstance(ident, str) and ident and len(ids) < HEARTBEAT_MAX_IDENTITIES:
                                ids.add(ident)
                elif result == _PAUSE:
                    break  # token revoked/rotated: stop; a later run retries the kept files
                else:  # transient (_RETRY): keep the files and back off
                    attempt += 1
                    if attempt > MAX_RETRIES:
                        break
                    delay = retry_after or min(BACKOFF_MAX_S, BACKOFF_MIN_S * 2 ** (attempt - 1))
                    sleep(min(delay, 30.0))
            else:
                idle += POLL_S
                sleep(POLL_S)
            if monotonic() >= hb_next:
                post_events(
                    full,
                    token,
                    [
                        _heartbeat(
                            instance,
                            counts,
                            ids,
                            now(),
                            mode,
                            mode_source=mode_source,
                            accounting={**_spool.ledger(p), **_stop_seen(p)},
                            failed_path=str(p.base / UPDATE_FAILED_FILE),
                        )
                    ],
                    on_workspace_mode=hear,
                )
                counts = {"allow": 0, "step_up": 0, "block": 0}
                ids = set()
                hb_next = monotonic() + HEARTBEAT_INTERVAL_S
        else:
            # Loop ended on the idle condition (NOT a break = token revoked / retries exhausted, where a
            # final POST would only fail): a clean shutdown. Tell the console so this point goes "stopped"
            # rather than aging into a stale "enforcement stopped reporting" page.
            try:
                post_events(
                    full,
                    token,
                    [
                        _heartbeat(
                            instance,
                            counts,
                            ids,
                            now(),
                            mode,
                            status="stopped",
                            mode_source=mode_source,
                            accounting={**_spool.ledger(p), **_stop_seen(p)},
                            failed_path=str(p.base / UPDATE_FAILED_FILE),
                        )
                    ],
                )
            except Exception:  # noqa: S110 — the inventory is advisory: it never stops shipping
                pass
    finally:
        _release_lock(p)
    return 0


def _unlink(f) -> None:
    try:
        f.unlink()
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    # The hook passes its own base dir as `--home` (an env var would need XTROM_DEV_OVERRIDES).
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        p = None
        if "--home" in args and args.index("--home") + 1 < len(args):
            from pathlib import Path

            from .state import LocalPaths

            base = Path(args[args.index("--home") + 1])
            p = LocalPaths(
                base=base, sessions=base / "sessions", audit=base / "audit.jsonl", config=base / "config.json"
            )
        return run(p)
    except Exception:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
