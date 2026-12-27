"""Stop all agents in the Python SDK and its coding-agent hook (docs/design/STOP-ALL-AGENTS.md): every call is refused,
monitor or not, however old the news is, and only an answer the SDK accepted releases it."""

import json
import time

import pytest
from xtrom.core import Policy
from xtrom_sdk import BlockedError, Session
from xtrom_sdk import reporter as R
from xtrom_sdk import workspace as W
from xtrom_sdk.local import hook as H
from xtrom_sdk.local import shipper as SH
from xtrom_sdk.local import state as S

NOW = 1_800_000_000.0
MON = {"mode": "monitor", "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW + 3600))}
STOP = {**MON, "held": {}, "stopped": True}


class Verifier:
    def __init__(self, payload):
        self.payload = payload

    def verify(self, _envelope):
        return self.payload


def test_the_stop_is_read_only_from_an_accepted_answer():
    assert W.parse({"workspace_mode": MON, "stop_all": True})["stopped"] is True
    assert "stopped" not in W.parse({"workspace_mode": MON})
    assert "stopped" not in W.parse({"workspace_mode": MON, "stop_all": "yes"})
    signed = {"workspace_mode": MON, "stop_all": True}
    assert W.parse({"directive": {}}, Verifier(signed))["stopped"] is True
    # Pinned to the policy key: the unsigned field is not believed, and a bad directive says nothing either way.
    assert "stopped" not in W.parse({"workspace_mode": MON, "stop_all": True}, Verifier({"workspace_mode": MON}))
    assert W.parse({"workspace_mode": MON, "stop_all": True}, Verifier(None)) == {"mode": "enforce", "expires_at": None}


@pytest.mark.parametrize("mode", [None, "off", {"mode": "off"}, {"mode": "monitor", "expires_at": "soon"}])
def test_a_stop_doesnt_depend_on_a_valid_mode(mode):
    want = {"mode": "enforce", "expires_at": None, "held": {}, "stopped": True}
    answer = {"workspace_mode": mode, "stop_all": True}
    assert W.parse(answer) == want
    assert W.parse({"directive": {}}, Verifier(answer)) == want
    assert W.parse({"workspace_mode": mode}) is None  # without a stop, a malformed mode still says nothing


def test_a_stop_is_enforced_in_monitor_and_never_goes_stale():
    assert W.held_as(STOP, "anyone", NOW + 90 * 86400) == "stopped"
    assert W.resolve("monitor", STOP, NOW - 90 * 86400, NOW) == ("enforce", "workspace")


def test_a_session_refuses_every_call_while_stopped():
    class Rep:
        wm, events = STOP, []

        def workspace_mode(self):
            return self.wm, NOW

        def report(self, e):
            self.events.append(e)

    s = Session("svc-a", mode="monitor", clock=lambda: NOW)
    s._reporter = rep = Rep()
    ran = []

    @s.guard()
    def read_file(path):
        ran.append(path)

    with pytest.raises(BlockedError) as e:
        read_file("x")
    assert e.value.decision.reason_code == "workspace.stopped" and not ran
    assert rep.events[-1]["verdict"] == "BLOCK" and rep.events[-1].get("mode") != "monitor"
    rep.wm = {**MON, "held": {}}
    read_file("x")
    assert ran == ["x"]


@pytest.mark.parametrize(
    "wm,code",
    [(STOP, "workspace.stopped"), ({**MON, "held": {"svc-a": {"mode": "block", "until": None}}}, "agent.quarantined")],
)
def test_a_stop_that_arrives_while_a_call_waits_for_approval_wins(wm, code):
    class Rep:
        wm = None

        def workspace_mode(self):
            return self.wm, NOW

        def report(self, e):
            pass

    rep = Rep()

    def approve(_decision):
        rep.wm = wm  # the stop lands before the person answers
        return True

    s = Session("svc-a", policy=Policy(capabilities={"wire_transfer"}), on_step_up=approve, clock=lambda: NOW)
    s._reporter = rep
    ran = []

    @s.guard()
    def wire_transfer(iban, amount):
        ran.append(amount)

    with pytest.raises(BlockedError) as e:
        wire_transfer("DE1", 50_000)
    assert e.value.decision.reason_code == code and not ran


def test_disconnecting_ends_a_stop_nothing_could_release(tmp_path, monkeypatch):
    from xtrom_sdk.local import install as I

    home = tmp_path / "home"
    monkeypatch.setenv("XTROM_LOCAL_HOME", str(home))
    q = S.paths(home)
    q.base.mkdir(parents=True)
    q.config.write_text(json.dumps({"mode": "enforce", "control_plane_url": "https://cp.example", "token": "t"}))
    S.write_workspace_mode(q.base, STOP, NOW)
    I.set_reporting("https://cp.example", "t2", home=home)  # a new token: still the workspace's to release
    assert S.stopped(q.config)
    I.set_reporting(None, None, home=home)
    assert not S.stopped(q.config)


def test_an_unverifiable_answer_never_releases_a_stop_and_the_heartbeat_confirms_it():
    rep = R.DecisionReporter("https://cp.example", "t")
    try:
        rep._note_mode(STOP)
        rep._note_mode({"mode": "enforce", "expires_at": None})
        assert W.held_as(rep.workspace_mode()[0], "svc-a", NOW) == "stopped"
        assert rep.heartbeat_event()["agents_stopped"] is True
        rep._note_mode({"mode": "enforce", "expires_at": None, "held": {}})
        assert W.held_as(rep.workspace_mode()[0], "svc-a", NOW) == ""
        assert "agents_stopped" not in rep.heartbeat_event()
    finally:
        rep.close()


def test_a_long_held_list_doesnt_hide_the_stop(monkeypatch):
    held = [{"agent": f"svc-{i:05d}-with-a-long-name", "mode": "block"} for i in range(5000)]
    body = json.dumps({"held_agents": held, "workspace_mode": MON, "stop_all": True}).encode()

    class Resp:
        status = 202

        def read(self, n=-1):
            return body[:n] if n > 0 else body

        def close(self):
            pass

    heard = []
    monkeypatch.setattr(R.token_opener, "open", lambda req, timeout=5: Resp())
    R.post_events("https://cp.example/v1/ingest", "t", [], on_workspace_mode=heard.append)
    assert heard and heard[0]["stopped"] is True and len(heard[0]["held"]) == 5000


@pytest.fixture
def p(tmp_path, monkeypatch):
    paths = S.LocalPaths(tmp_path, tmp_path / "sessions", tmp_path / "audit.jsonl", tmp_path / "config.json")
    paths.config.write_text(json.dumps({"mode": "monitor"}))
    monkeypatch.setattr(H, "_report", lambda *a, **k: None)
    return paths


CALL = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "a.txt"}}


def test_the_hook_refuses_every_tool_call_while_stopped(p):
    assert H.evaluate(CALL, p)[0] is None
    S.write_workspace_mode(p.base, STOP, NOW - 90 * 86400)
    for tool, args in (
        ("Read", {"file_path": "a.txt"}),
        ("Bash", {"command": "ls"}),
        ("mcp__x__y", {}),
        ("Unknown", {}),
    ):
        word, reason = H.evaluate({**CALL, "tool_name": tool, "tool_input": args}, p)
        assert word == "deny" and "stopped every agent" in reason, tool
    S.write_workspace_mode(p.base, {"mode": "monitor", "expires_at": MON["expires_at"]})  # didn't verify
    assert H.evaluate(CALL, p)[0] == "deny"
    assert SH._stop_seen(p) == {"agents_stopped": True}
    S.write_workspace_mode(p.base, {"mode": "enforce", "expires_at": None, "held": {}})  # released
    assert H.evaluate(CALL, p)[0] is None and SH._stop_seen(p) == {}
