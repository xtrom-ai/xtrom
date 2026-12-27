"""
DecisionReporter — ships privacy-scrubbed decision METADATA from the SDK (data plane) to the
control-plane ingest API, authenticated by the tenant's enrollment token.

Invariants:
  • NEVER blocks or breaks enforcement. Reporting runs on a bounded background queue; a full queue
    drops (counted in `dropped`), it never stalls the agent's tool call.
  • Transient delivery failures (network, timeout, 408/425/429/5xx) keep the batch and retry with
    backoff, honouring Retry-After — the same policy as the gateway's ingest sink. 401/403 or a
    redirect pause for 5 minutes and keep the batch; any other 4xx drops it. Events carry ids and the
    control plane writes them idempotently, so a retry never double-counts.
  • Sends METADATA ONLY (action, verdict, layer, reason_code, identity, ts) — never the free-text
    reason and never raw argument values, so agent data stays in the customer's process.
  • Zero third-party deps (urllib) so the SDK stays pip-light.
  • Heartbeats: every `heartbeat_interval` seconds (default 60, first beat on start) the reporter also
    ships a liveness beat — window verdict counts, latency percentiles, identities seen (max 200, `identities_truncated`
    on overflow), events dropped since the previous beat —
    so the console can tell "no blocks" apart from "enforcement isn't running".
  • Delivery accounting: every decision carries this reporter's random `stream` id and a `seq`
    counted from 1, and each heartbeat carries `last_seq` plus `dropped_total` (everything shed since
    start). The control plane compares them with what it stored, so decisions that were made but
    never arrived — and weren't reported as shed — show up in enforcement health.
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import random
import re
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from typing import Any

INGEST_PATH = "/v1/ingest"
HEARTBEAT_MAX_IDENTITIES = 200  # matches the control plane cap; overflow sets identities_truncated
_LATENCY_WINDOW = 4096
_INSTANCE_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")
BACKOFF_MIN_S = 2.0
BACKOFF_MAX_S = 300.0
AUTH_PAUSE_S = 300.0  # 401/403: token revoked or rotated — keep the evidence, stop hammering
RETRY_AFTER_CAP_S = 3600.0

_OK, _RETRY, _PAUSE, _REJECT = "ok", "retry", "pause", "reject"


def _retry_after(value) -> float | None:
    try:
        secs = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return min(RETRY_AFTER_CAP_S, max(1.0, secs)) if secs >= 0 else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Every call that carries the enrollment token refuses to follow a redirect: urllib would otherwise
    re-send the Authorization header to wherever a 301/302/303 points. The 3xx surfaces as an HTTPError and
    classifies as a pause."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# The opener for token-bearing control-plane calls (ingest here, the update directive in local.shipper).
token_opener = urllib.request.build_opener(_NoRedirect)


def _classify(code: int) -> str:
    if 200 <= code < 300:
        return _OK
    if code in (401, 403) or 300 <= code < 400:
        return _PAUSE
    if code in (408, 425, 429) or code >= 500:
        return _RETRY
    return _REJECT


# An ingest answer is a few hundred bytes, plus about 120 per held agent. One cut short can't be parsed, and the SDK
# would miss a quarantine or a stop, so this leaves room for a long list while still bounding the read.
_RESPONSE_CAP = 1024 * 1024


def post_events(
    url: str, token: str, events: list[dict], timeout: float = 5.0, on_workspace_mode=None
) -> tuple[str, float | None]:
    """POST one batch to the ingest API → (result, retry_after_seconds). The single delivery path:
    DecisionReporter._send and the background shipper both call it, so classification/retry semantics
    stay identical. `url` is the full ingest URL (base + INGEST_PATH); never raises — a down control
    plane classifies as _RETRY so the caller keeps the batch. `on_workspace_mode`, when given, receives the
    validated workspace mode the response carries (xtrom_sdk.workspace)."""
    try:
        body = json.dumps({"events": events}).encode("utf-8")
        req = urllib.request.Request(  # noqa: S310 — scheme enforced by require_secure_url()
            url,
            data=body,
            method="POST",
            headers={
                "content-type": "application/json",
                "authorization": "Bearer " + token,
                "x-xtrom-api-version": "1",  # == xtrom_sdk.API_VERSION (not imported: avoids a cycle)
            },
        )
        # scheme enforced by require_secure_url()
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        resp = token_opener.open(req, timeout=timeout)
        try:
            raw = resp.read(_RESPONSE_CAP) if on_workspace_mode is not None else resp.read(1)
        finally:
            getattr(resp, "close", lambda: None)()
        result = _classify(int(getattr(resp, "status", 200) or 200))
        if result == _OK and on_workspace_mode is not None:
            try:
                from .directive import from_env as _directive_verifier
                from .workspace import parse as _parse_mode

                wm = _parse_mode(json.loads(raw.decode("utf-8")), _directive_verifier())
                if wm is not None:
                    on_workspace_mode(wm)
            except Exception:  # noqa: BLE001, S110 — an unreadable body leaves the mode as it was
                pass
        return result, None
    except urllib.error.HTTPError as e:
        return _classify(e.code), _retry_after(e.headers.get("Retry-After") if e.headers else None)
    except Exception:
        # A down/unreachable control plane must NEVER affect the agent: keep the batch and retry.
        return _RETRY, None


def _instance_id() -> str:
    host = _INSTANCE_UNSAFE.sub("-", socket.gethostname() or "")[:40] or "sdk"
    return f"{host}-{os.getpid()}-{uuid.uuid4().hex[:6]}"[:64]


def _pct(sorted_vals: list[int], p: float) -> int:
    k = int(p / 100 * (len(sorted_vals) - 1) + 0.5)
    return sorted_vals[max(0, min(k, len(sorted_vals) - 1))]


class DecisionReporter:
    def __init__(
        self,
        control_plane_url: str,
        token: str,
        batch: int = 50,
        interval: float = 2.0,
        max_queue: int = 10_000,
        heartbeat_interval: float = 60.0,
    ) -> None:
        require_secure_url(control_plane_url)
        self._url = control_plane_url.rstrip("/") + INGEST_PATH
        # The workspace mode the last accepted batch carried (xtrom_sdk.workspace), and when it arrived.
        self._workspace: tuple[dict, float] | None = None
        self._token = token
        self._batch = batch
        self._interval = interval
        self._q: queue.Queue[dict] = queue.Queue(maxsize=max_queue)
        self._max_queue = max_queue
        self._held: list[dict] = []  # a failed batch kept for retry, delivered before the queue
        self._attempt = 0
        self._resume_at = 0.0  # monotonic: no delivery attempts before this
        self.dropped = 0  # observability: events shed under backpressure (cumulative)
        self._hb_dropped_mark = 0  # `dropped` at the last beat — heartbeats report the per-window delta
        # Heartbeat window (0 disables). Guarded by _hb_lock: report() runs on agent threads.
        self._hb_every = float(heartbeat_interval or 0)
        self._hb_next = time.monotonic()  # first beat on the first loop pass
        self._hb_lock = threading.Lock()
        self._hb_counts = {"allow": 0, "step_up": 0, "block": 0}
        self._hb_ids: set[str] = set()
        self._hb_ids_truncated = False
        self._hb_lat: list[int] = []
        self._hb_mode: str | None = None
        self._hb_policy: str | None = None
        # Where the heartbeat reads the enforced policy for its fingerprint (Session.attach); None → not reported.
        self._policy_source: Callable[[], Any] | None = None
        self.instance_id = _instance_id()
        self.stream = uuid.uuid4().hex[:16]  # new per process: a restart starts a fresh count
        self._seq = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, name="xtrom-reporter", daemon=True)
        self._t.start()
        # Stop the background thread cleanly at interpreter exit. A daemon thread left running into
        # CPython teardown can SIGSEGV (exit 139) as the interpreter tears down under it — this makes
        # shutdown deterministic (final flush + join) for production agents AND tests.
        self._atexit_close = lambda: self.close(send_stopped=True)
        atexit.register(self._atexit_close)

    def report(self, event: dict) -> None:
        """Enqueue a decision event. Non-blocking: if the queue is full we drop (enforcement first)."""
        with self._hb_lock:
            self._seq += 1
            event = {**event, "stream": self.stream, "seq": self._seq}
        if self._hb_every > 0:
            self._observe(event)
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def _observe(self, event: dict) -> None:
        v = str(event.get("verdict") or "").lower()
        with self._hb_lock:
            if v in self._hb_counts:
                self._hb_counts[v] += 1
            ident = event.get("identity")
            if isinstance(ident, str) and ident and ident not in self._hb_ids:
                if len(self._hb_ids) < HEARTBEAT_MAX_IDENTITIES:
                    self._hb_ids.add(ident)
                else:
                    self._hb_ids_truncated = True
            lat = event.get("latency_us")
            # 0 = "not measured" on older engines; counting it would fake a sub-µs p50.
            if isinstance(lat, int) and not isinstance(lat, bool) and lat > 0 and len(self._hb_lat) < _LATENCY_WINDOW:
                self._hb_lat.append(lat)
            if event.get("mode") in ("enforce", "monitor"):
                self._hb_mode = event["mode"]
            if event.get("policy_version"):
                self._hb_policy = str(event["policy_version"])

    def heartbeat_event(self, status: str | None = None) -> dict:
        """Snapshot + reset the window as a signals-v2 heartbeat (sent even with zero traffic)."""
        from . import __version__

        with self._hb_lock:
            counts, ids, lat = dict(self._hb_counts), sorted(self._hb_ids), sorted(self._hb_lat)
            mode, policy, truncated = self._hb_mode, self._hb_policy, self._hb_ids_truncated
            self._hb_counts = {"allow": 0, "step_up": 0, "block": 0}
            self._hb_ids, self._hb_lat, self._hb_ids_truncated = set(), [], False
            total = int(self.dropped)
            dropped, self._hb_dropped_mark = max(0, total - self._hb_dropped_mark), total
            last_seq = self._seq
        ev = {
            "kind": "heartbeat",
            "mediator": "sdk-py",
            "mediator_version": __version__,
            "instance_id": self.instance_id,
            "interval_s": int(min(3600, max(10, self._hb_every))),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "counts": counts,
            "dropped": dropped,
            "stream": self.stream,
            "last_seq": last_seq,
            "dropped_total": total,
        }
        if status in ("stopping", "stopped"):
            ev["status"] = status
        if ids:
            ev["identities"] = ids
        if truncated:
            ev["identities_truncated"] = True
        if lat:
            ev["latency_us"] = {"p50": _pct(lat, 50), "p95": _pct(lat, 95), "p99": _pct(lat, 99)}
        if mode:
            ev["mode"] = mode
        if policy:
            ev["policy_version"] = policy
        if self._workspace and self._workspace[0].get("stopped") is True:
            ev["agents_stopped"] = True  # how the console sees a stop arrive
        if self._policy_source is not None:
            from .fingerprint import policy_fingerprint

            try:
                fp = policy_fingerprint(self._policy_source())
            except Exception:  # noqa: BLE001 — a heartbeat is sent whatever the policy source does
                fp = ""
            if fp:
                ev["policy_fingerprint"] = fp
        return ev

    def attach_policy(self, source: Callable[[], Any]) -> None:
        """Report a fingerprint of the policy `source()` returns in every heartbeat (read at each beat, so a policy
        changed at runtime is reported as changed)."""
        self._policy_source = source

    def _beat_due(self) -> bool:
        if self._hb_every <= 0 or time.monotonic() < self._hb_next:
            return False
        self._hb_next = time.monotonic() + self._hb_every
        return True

    def _loop(self) -> None:
        while not self._stop.is_set():
            wait = self._resume_at - time.monotonic()
            if wait > 0:
                self._stop.wait(min(self._interval, wait))
                continue
            batch = self._drain()
            if self._beat_due():
                batch.append(self.heartbeat_event())  # rides the same authenticated POST
            if batch:
                self._post(batch)
            else:
                self._stop.wait(self._interval)

    def _drain(self) -> list[dict]:
        out = self._held[: self._batch]
        del self._held[: len(out)]
        if not out:
            try:
                out.append(self._q.get(timeout=self._interval))
            except queue.Empty:
                return out
        while len(out) < self._batch:
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                break
        return out

    def _post(self, batch: list[dict]) -> None:
        result, retry_after = self._send(batch)
        if result == _OK:
            self._attempt = 0
            return
        if result == _REJECT:
            self.dropped += len(batch)
            return
        if result == _PAUSE:
            delay = AUTH_PAUSE_S
        else:
            self._attempt += 1
            backoff = min(BACKOFF_MAX_S, BACKOFF_MIN_S * 2 ** (self._attempt - 1))
            delay = retry_after or backoff * random.uniform(0.5, 1.0)  # noqa: S311 — retry jitter, not a secret
        self._resume_at = time.monotonic() + delay
        self._hold(batch)

    def _hold(self, batch: list[dict]) -> None:
        """Keep a failed batch at the front for retry, within the same bound as the queue."""
        room = max(0, self._max_queue - len(self._held))
        keep = batch[:room]
        self.dropped += len(batch) - len(keep)
        self._held[:0] = keep

    def _send(self, batch: list[dict]) -> tuple[str, float | None]:
        return post_events(self._url, self._token, batch, timeout=5, on_workspace_mode=self._note_mode)

    def _note_mode(self, wm: dict) -> None:
        from .workspace import carry

        wm = carry(wm, self._workspace[0] if self._workspace else None)
        self._workspace = (wm, time.time())  # one tuple assignment: atomic for readers

    def workspace_mode(self) -> tuple[dict | None, float | None]:
        """(mode dict, received_at) from the control plane, or (None, None) before the first answer."""
        w = self._workspace
        return (w[0], w[1]) if w else (None, None)

    def flush(self, timeout: float = 5.0) -> None:
        """Best-effort drain (e.g. on shutdown). Sends whatever is queued, bounded by timeout. Makes
        one attempt even inside a backoff window, and stops at the first failure."""
        deadline = time.time() + timeout
        while (self._held or not self._q.empty()) and time.time() < deadline:
            batch = self._drain()
            if batch:
                self._post(batch)
                if self._resume_at > time.monotonic():
                    break

    def close(self, timeout: float = 5.0, send_stopped: bool = False) -> None:
        """Stop the background thread cleanly (idempotent). Signals the loop to exit, joins it, then
        does a best-effort final flush. Called automatically at interpreter exit (atexit); callers may
        also invoke it explicitly (e.g. tests, or an agent shutting down a Session)."""
        if self._stop.is_set():
            return
        self._stop.set()  # loop exits after its current (<= interval) drain
        self._t.join(timeout=timeout)  # bounded wait — never hang shutdown
        try:
            self.flush(timeout=1.0)  # send anything still queued, in the caller's thread
        except Exception:  # noqa: S110 — close() never raises; unsent events stay in the caller's spool
            pass
        if send_stopped and self._hb_every > 0:
            try:
                self._post([self.heartbeat_event("stopped")])
            except Exception:  # noqa: S110 — the stopped heartbeat is best-effort
                pass
        try:
            atexit.unregister(self._atexit_close)  # don't keep a closed reporter alive via the atexit ref
        except Exception:  # noqa: S110 — already unregistered
            pass


_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def require_secure_url(url: str) -> str:
    """The bearer token rides on every request: refuse plaintext HTTP except to this machine."""
    from urllib.parse import urlparse

    u = urlparse(str(url or ""))
    host = (u.hostname or "").lower()
    if u.scheme == "https" and host:
        return url
    if u.scheme == "http" and (host in _LOOPBACK or host.endswith(".localhost")):
        return url
    raise ValueError("control-plane URL must be https:// (plain http is allowed only for localhost)")


_OWNER_RX = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")
_DEVICE_RX = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CLIENT_RX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")


def attribution(owner: str | None = None, device: str | None = None, client: str | None = None) -> dict:
    """Human-owner attribution for a session: explicit values, else XTROM_OWNER / XTROM_DEVICE /
    XTROM_CLIENT. Values that don't fit the (control-plane-enforced) shapes are dropped, not sent."""
    vals = {
        "owner": owner or os.environ.get("XTROM_OWNER"),
        "device": device or os.environ.get("XTROM_DEVICE"),
        "client": client or os.environ.get("XTROM_CLIENT"),
    }
    rx = {"owner": _OWNER_RX, "device": _DEVICE_RX, "client": _CLIENT_RX}
    return {k: v for k, v in vals.items() if isinstance(v, str) and rx[k].match(v)}


def decision_event(
    identity: str,
    decision,
    *,
    session_id: str | None = None,
    mode: str | None = None,
    approved: bool | None = None,
    owner: str | None = None,
    device: str | None = None,
    client: str | None = None,
    taint_source: bool = False,
    result=None,
    context_flags=(),
) -> dict:
    """Map an engine decision → the metadata-only ingest event (no raw arg values).

    Signals v2 adds provenance/blast-radius METADATA the control plane turns into customer
    value (stopped exfiltration, would-have-blocked in monitor mode, approval friction):
    sink_class, tainted, taint_sources (coarse origin tags), context_tainted, latency_us,
    plus mediator/session/mode. `taint_source` marks a guard(source=True) call: its OUTPUT is
    labeled untrusted and taints the session. Decisions from older engines simply omit the v2 block.

    `result` (an engine ResultInspection) is what the call RETURNED, reduced to closed-enum flags
    + a byte count; `context_flags` are the flags of everything the session had ingested BEFORE
    this call. Neither ever carries content."""
    from . import __version__

    verdict = getattr(decision, "verdict", None)
    vname = getattr(verdict, "name", None) or getattr(verdict, "value", None) or str(verdict)
    vname = str(vname).upper()
    # NOTE: the free-text `reason` is intentionally NOT sent. It can interpolate raw
    # argument-derived values (destination host, transfer amount, exception text, taint
    # origins), which would cross the trust boundary to the control plane. Only the closed-enum
    # `reason_code` leaves; the console renders human text from it. The value-bearing `reason`
    # stays in the local audit / data plane. This is what makes "no raw values leave" true.
    ev = {
        "id": uuid.uuid4().hex,
        "identity": identity,
        "action": getattr(decision, "action", "?"),
        "verdict": vname,
        "layer": getattr(decision, "layer", ""),
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mediator": "sdk-py",
        "mediator_version": __version__,
    }
    for k in ("reason_code", "policy_version"):
        if getattr(decision, k, ""):
            ev[k] = getattr(decision, k)
    if hasattr(decision, "sink_class"):
        try:
            from xtrom.core import decision_signals

            ev.update(decision_signals(decision))
        except Exception:  # noqa: S110 — an older engine without signals v2 — ship v1 metadata only
            pass
    if taint_source:
        ev["taint_source"] = True
    if result is not None:
        try:
            ev.update(result.signals())
        except Exception:  # noqa: S110 — an engine result without signals ships without them
            pass
    if context_flags:
        ev["context_flags"] = sorted(set(context_flags))
    if session_id:
        ev["session_id"] = session_id
    if mode in ("enforce", "monitor"):
        ev["mode"] = mode
    if vname == "STEP_UP" and approved is not None:
        ev["approved"] = bool(approved)
    for k, v in (("owner", owner), ("device", device), ("client", client)):
        if v:
            ev[k] = v
    return ev
