"""Local mode with no account (docs/design/PUBLIC-INSTALL.md): `xtrom log`, `xtrom status`, `xtrom connect`, the
install summary and agent aliases. Everything here runs against a temporary home; nothing touches the network."""

import json
from pathlib import Path

import pytest
from xtrom_sdk.local import agents, view
from xtrom_sdk.local.cli import main
from xtrom_sdk.local.install import read_config, set_reporting

NOW = 1_800_000_000.0  # 2027-01-15T08:00:00Z


def _ts(seconds_ago: float) -> str:
    import time

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("XTROM_DEV_OVERRIDES", "1")
    monkeypatch.setenv("XTROM_LOCAL_HOME", str(h / ".xtrom" / "local"))
    for k in ("XTROM_CONTROL_PLANE_URL", "XTROM_TOKEN", "XTROM_INSTALL_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    return h


def _audit(home: Path, rows: list[dict]) -> Path:
    p = home / ".xtrom" / "local" / "audit.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
    return p


ROWS = [
    {"ts": _ts(7200), "client": "claude-code", "tool_name": "Bash", "verdict": "ALLOW", "reason_code": "policy.allow"},
    {
        "ts": _ts(600),
        "client": "cursor",
        "tool_name": "Shell",
        "verdict": "BLOCK",
        "reason_code": "egress.secret_non_allowlisted",
    },
    {
        "ts": _ts(60),
        "client": "copilot-cli",
        "tool_name": "bash",
        "verdict": "STEP_UP",
        "mode": "monitor",
        "reason_code": "ifc.context_tainted_stepup",
    },
]


def test_reasons_come_from_the_engine_wording_shared_with_the_console():
    assert view.reason_text("egress.secret_non_allowlisted") == "A secret was headed to a host not on the allowlist"
    assert view.reason_text("some.new_code") == "Some new code"  # unknown degrades, never blank
    assert view.reason_text("") == ""


def test_since_is_a_number_and_a_unit():
    assert (view.parse_since("30m"), view.parse_since("2h"), view.parse_since("7d")) == (1800, 7200, 604800)
    assert view.parse_since(None) is None
    for bad in ("soon", "5", "1w", "-1h"):
        with pytest.raises(ValueError):
            view.parse_since(bad)


def test_log_is_newest_first_stopped_only_by_default_and_skips_junk(home):
    p = _audit(home, ROWS)
    stopped = view.read_audit(p, now=NOW)
    assert [r["verdict"] for r in stopped] == ["STEP_UP", "BLOCK"]
    everything = view.read_audit(p, include_allowed=True, now=NOW)
    assert [r["verdict"] for r in everything] == ["STEP_UP", "BLOCK", "ALLOW"]
    assert [r["verdict"] for r in view.read_audit(p, include_allowed=True, since_s=3600, now=NOW)] == [
        "STEP_UP",
        "BLOCK",
    ]
    assert len(view.read_audit(p, include_allowed=True, limit=1, now=NOW)) == 1
    assert view.read_audit(home / "missing.jsonl", now=NOW) == []


def test_log_lines_say_who_what_and_why_in_words():
    lines = view.log_lines(ROWS[::-1], now=NOW, include_allowed=True)
    assert "GitHub Copilot CLI" in lines[0] or "Copilot" in lines[0]
    assert "Would ask" in lines[0]  # monitor: it ran, it would have asked
    assert "Blocked" in lines[1] and "A secret was headed to a host not on the allowlist" in lines[1]
    assert "Claude Code" in lines[2] and "Allowed" in lines[2]
    assert view.log_lines([], include_allowed=False)[0].startswith("Nothing stopped yet")


def test_log_never_prints_terminal_control_characters():
    evil = {
        "ts": _ts(5),
        "client": "x\x1b]0;pwn\x07",
        "tool_name": "mcp__s__\x1b[2J\x1b]8;;https://e\x07go",
        "verdict": "BLOCK",
        "reason_code": "a.\x1bb",
    }
    line = view.log_lines([evil], now=NOW)[0]
    assert "\x1b" not in line and "\x07" not in line


def test_install_summary_names_the_command_that_works_here(monkeypatch, tmp_path):
    from xtrom_sdk.local import cli

    venv_bin = tmp_path / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "xtrom").write_text("")
    monkeypatch.setattr(cli.sys, "argv", [str(venv_bin / "xtrom"), "install"])
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # the venv isn't on PATH
    assert cli._self_command() == str(venv_bin / "xtrom")
    monkeypatch.setattr(cli.sys, "argv", ["/x/lib/python3.12/site-packages/xtrom_sdk/__main__.py"])
    assert cli._self_command() == "xtrom"
    assert "  ~/.xtrom/venv/bin/xtrom log" in "\n".join(
        view.install_summary(["Claude Code"], reporting=False, monitor=False, cmd="~/.xtrom/venv/bin/xtrom")
    )


def test_status_lines_cover_protected_broken_and_missing():
    rows = [
        {"agent": "claude", "label": "Claude Code", "installed": True, "runtime_ok": True, "reporting": False},
        {"agent": "cursor", "label": "Cursor", "installed": True, "runtime_ok": False, "reporting": False},
        {"agent": "codex", "label": "Codex", "installed": False, "runtime_ok": False, "reporting": False},
    ]
    lines = view.status_lines(rows)
    assert "protected · enforcing · local only" in lines[0]
    assert "broken" in lines[1] and "xtrom install" in lines[1]
    assert "not protected" in lines[2] and "--agent codex" in lines[2]
    assert "monitoring" in view.status_lines(rows[:1], mode="monitor")[0]
    assert view.status_lines([])[0].startswith("No coding agents found")


def test_the_names_people_type_resolve_to_agents(home):
    assert agents.resolve("claude-code", home) == ["claude"]
    assert agents.resolve("claude-code,gemini-cli", home) == ["claude", "gemini"]
    with pytest.raises(ValueError):
        agents.resolve("claude-cod", home)  # a typo still protects nothing silently


def test_connect_turns_reporting_on_and_off_and_keeps_every_other_setting(home):
    cfg = home / ".xtrom" / "local" / "config.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mode": "monitor", "strict": True}))
    assert set_reporting("https://api.example.test", "xtrom_dp_" + "a" * 40) is True
    c = read_config()
    assert (c["mode"], c["strict"], c["control_plane_url"]) == ("monitor", True, "https://api.example.test")
    assert oct(cfg.stat().st_mode & 0o777) == "0o600"
    assert set_reporting(None, None) is False
    assert read_config() == {"mode": "monitor", "strict": True}
    for url, tok in (("http://api.example.test", "t"), ("https://api.example.test", None)):
        with pytest.raises(ValueError):
            set_reporting(url, tok)


def test_cli_install_summary_status_and_log_with_no_account(home, capsys):
    assert main(["install", "--agent", "claude-code"]) == 0
    out = capsys.readouterr().out
    assert "Xtrom is protecting: Claude Code." in out and "Nothing is sent anywhere; no account needed." in out
    assert main(["status"]) == 0
    assert "Claude Code" in capsys.readouterr().out
    assert main(["status", "--json"]) == 0  # the stable contract for scripts
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["agent"] == "claude" and rows[0]["installed"] is True and rows[0]["reporting"] is False
    _audit(home, ROWS)
    assert main(["log", "--json", "--all"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3
    assert main(["log", "--since", "soon"]) == 2


def test_cli_connect_needs_a_url_and_a_real_token(home, capsys, monkeypatch):
    assert main(["connect", "--token", "xtrom_dp_" + "b" * 40]) == 2  # no --url
    assert main(["connect", "--url", "https://api.example.test", "--token", "not-a-token"]) == 2
    monkeypatch.setenv("XTROM_INSTALL_TOKEN", "xtrom_dp_" + "c" * 40)
    assert main(["connect", "--url", "https://api.example.test", "--token-stdin"]) == 0
    assert "decision metadata only" in capsys.readouterr().out
    assert read_config()["control_plane_url"] == "https://api.example.test"
    assert main(["connect", "--off"]) == 0
    assert "control_plane_url" not in read_config()
