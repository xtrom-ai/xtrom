"""The workspace mode in the Python SDK (docs/design/WORKSPACE-MODE.md): it wins over the local mode both
ways, monitor loosens only while fresh and unexpired, and nothing stale, malformed or absent loosens."""

import json
import tempfile
import time
from pathlib import Path

from xtrom_sdk import workspace as W  # noqa: E402
from xtrom_sdk.local import state as S  # noqa: E402

NOW = 1_800_000_000.0


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


MON = {"mode": "monitor", "expires_at": iso(NOW + 3600)}


def test_parse_accepts_only_a_well_formed_answer():
    assert W.parse({"workspace_mode": MON}) == {**MON, "held": {}}
    assert W.parse({"workspace_mode": {"mode": "enforce", "expires_at": "x"}}) == {
        "mode": "enforce",
        "expires_at": None,
        "held": {},
    }
    for bad in (
        {},
        {"workspace_mode": None},
        {"workspace_mode": {"mode": "off"}},
        {"workspace_mode": {"mode": "monitor"}},
        {"workspace_mode": {"mode": "monitor", "expires_at": "soon"}},
    ):
        assert W.parse(bad) is None, bad


def test_the_workspace_wins_both_ways_and_monitor_needs_to_be_fresh_and_live():
    assert W.resolve("monitor", None, None, NOW) == ("monitor", "local")  # never heard: local
    assert W.resolve("monitor", {"mode": "enforce"}, NOW - 10 * 86400, NOW) == ("enforce", "workspace")  # sticks
    assert W.resolve("enforce", MON, NOW - 60, NOW) == ("monitor", "workspace")
    assert W.resolve("enforce", MON, NOW - W.FRESH_S - 1, NOW) == ("enforce", "workspace_stale")
    assert W.resolve("monitor", MON, NOW - 60, NOW + 3601) == ("enforce", "workspace_stale")  # past its end
    assert W.resolve("monitor", MON, None, NOW) == ("enforce", "workspace_stale")


def test_reporter_hears_the_mode_on_an_accepted_batch_only():
    import xtrom_sdk.reporter as R

    heard = []

    class Resp:
        def __init__(self, status, body):
            self.status, self._b = status, body

        def read(self, n=-1):
            return self._b[:n] if n and n > 0 else self._b

        def close(self):
            pass

    old = R.token_opener.open
    try:
        R.token_opener.open = lambda req, timeout=5: Resp(202, json.dumps({"workspace_mode": MON}).encode())
        assert R.post_events("https://cp.example/v1/ingest", "t", [], on_workspace_mode=heard.append)[0] == R._OK
        R.token_opener.open = lambda req, timeout=5: Resp(202, b"not json")
        R.post_events("https://cp.example/v1/ingest", "t", [], on_workspace_mode=heard.append)
    finally:
        R.token_opener.open = old
    assert heard == [{**MON, "held": {}}]


def test_a_session_follows_the_workspace_both_ways():
    from xtrom_sdk import Session

    class Rep:
        wm = (None, None)

        def report(self, *a, **k):
            pass

        def workspace_mode(self):
            return self.wm

    s = Session("svc", mode="enforce")
    rep = Rep()
    s._reporter = rep
    assert s.mode_and_source() == ("enforce", "local")
    rep.wm = ({"mode": "monitor", "expires_at": iso(time.time() + 3600)}, time.time())
    assert s.mode == "monitor"
    s.mode = "monitor"
    rep.wm = ({"mode": "enforce", "expires_at": None}, time.time() - 86400)
    assert s.mode_and_source() == ("enforce", "workspace")  # the workspace wins over code
    rep.wm = ({"mode": "monitor", "expires_at": iso(time.time() + 3600)}, time.time() - W.FRESH_S - 5)
    assert s.mode == "enforce"  # stale monitor never loosens


def test_the_hook_applies_what_the_shipper_saved_and_fails_safe():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        cfg = base / "config.json"
        cfg.write_text(json.dumps({"mode": "monitor"}))
        assert S.resolve_mode(cfg, NOW)[0] == "monitor"  # never heard: the config
        S.write_workspace_mode(base, {"mode": "enforce", "expires_at": None}, NOW)
        assert S.resolve_mode(cfg, NOW) == ("enforce", "workspace")  # workspace wins over config
        S.write_workspace_mode(base, MON, NOW)
        assert S.resolve_mode(cfg, NOW + 60) == ("monitor", "workspace")
        assert S.resolve_mode(cfg, NOW + W.FRESH_S + 1) == ("enforce", "workspace_stale")
        assert oct((base / S.WORKSPACE_FILE).stat().st_mode & 0o777) == "0o600"
        (base / S.WORKSPACE_FILE).write_text("{garbage")  # unreadable: as if never heard
        assert S.resolve_mode(cfg, NOW)[0] == "monitor"
        (base / S.WORKSPACE_FILE).write_text(json.dumps({"mode": "monitor", "received_at": NOW}))  # no expiry
        assert S.resolve_mode(cfg, NOW)[0] == "monitor" and S.resolve_mode(cfg, NOW)[1] == "config"


def test_the_enrollment_token_never_follows_a_redirect():
    """urllib re-sends Authorization to wherever a 302 points; the token-bearing opener refuses, so the target
    never sees the token and the batch pauses (the documented reaction to a redirect)."""
    import http.server
    import threading

    from xtrom_sdk.reporter import post_events

    seen = {}

    class Elsewhere(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["auth"] = self.headers.get("authorization")
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    class ControlPlane(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{elsewhere.server_port}/x")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    elsewhere = http.server.HTTPServer(("127.0.0.1", 0), Elsewhere)
    cp = http.server.HTTPServer(("127.0.0.1", 0), ControlPlane)
    for s in (elsewhere, cp):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        result, _ = post_events(f"http://127.0.0.1:{cp.server_port}/v1/ingest", "xtrom_dp_secret", [{"id": "e1"}])
    finally:
        elsewhere.shutdown()
        cp.shutdown()
    assert "auth" not in seen and result == "pause"


def test_a_quarantined_or_held_agent_is_stopped_even_in_monitor():
    """Containment that stops the agent (design/CONTAINMENT-ENFORCEMENT.md): the workspace's quarantine refuses
    every call by the agent, a SOC hold makes every call wait for a person, in monitor mode too; an unverifiable
    answer never releases them."""
    from xtrom_sdk import BlockedError, Session, StepUpRequired

    class Rep:
        wm = None

        def workspace_mode(self):
            return self.wm, NOW

        def report(self, _e):
            pass

    s = Session("svc-a", mode="monitor", clock=lambda: NOW)
    s._reporter = Rep()

    @s.guard()
    def read_file(path):
        return "ok"

    assert read_file("x") == "ok"
    s._reporter.wm = {**MON, "held": W._held([{"agent": "svc-a", "mode": "block"}])}
    try:
        read_file("x")
        raise AssertionError("a quarantined agent's call must be refused, monitor or not")
    except BlockedError as e:
        assert e.decision.reason_code == "agent.quarantined"
    s._reporter.wm = {**MON, "held": W._held([{"agent": "svc-a", "mode": "hold", "until": int(NOW + 60)}])}
    try:
        read_file("x")
        raise AssertionError("a held agent's call must wait for a person")
    except StepUpRequired as e:
        assert e.decision.reason_code == "agent.held"
    s._reporter.wm = {**MON, "held": W._held([{"agent": "svc-a", "mode": "hold", "until": int(NOW - 1)}])}
    assert read_file("x") == "ok"  # the hold ended
    s._reporter.wm = {**MON, "held": W._held([{"agent": "svc-b", "mode": "block"}])}
    assert read_file("x") == "ok"  # another agent's quarantine


def test_an_unverifiable_answer_never_releases_a_hold():
    from xtrom_sdk import reporter as R

    rep = R.DecisionReporter("https://cp.example", "t")
    try:
        rep._note_mode({**MON, "held": W._held([{"agent": "svc-a", "mode": "block"}])})
        rep._note_mode({"mode": "enforce", "expires_at": None})  # a directive that didn't verify
        assert W.held_as(rep.workspace_mode()[0], "svc-a", NOW) == "block"
        rep._note_mode({"mode": "enforce", "expires_at": None, "held": {}})  # a verified release
        assert W.held_as(rep.workspace_mode()[0], "svc-a", NOW) == ""
    finally:
        rep.close()


def test_a_cloud_metadata_destination_is_refused_even_in_monitor():
    """Monitor is for policy rollout; a cloud metadata or link-local destination is an attack control, refused in
    monitor too (docs/design/WORKSPACE-MODE.md). Other would-blocks still go through in monitor."""
    from xtrom import Policy
    from xtrom_sdk import BlockedError, Session

    s = Session("svc-a", policy=Policy(capabilities={"http_post"}), mode="monitor", clock=lambda: NOW)

    @s.guard()
    def http_post(url, body):
        return "sent"

    try:
        http_post("http://169.254.169.254/latest/meta-data/", "x")
        raise AssertionError("a metadata destination must be refused in monitor")
    except BlockedError as e:
        assert e.decision.reason_code == "egress.cloud_metadata"

    @s.guard()
    def delete_repo(name):
        return "deleted"

    assert delete_repo("x") == "deleted"  # an ordinary would-block (out of scope) is observed, not refused
    assert s.decisions[-1].verdict.name == "BLOCK"
