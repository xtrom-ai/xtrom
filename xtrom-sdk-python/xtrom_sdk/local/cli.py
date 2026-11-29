from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path

from . import agents, view
from . import discover as discover_mod
from .hook import main as hook_main
from .install import _settings_path, install, paths, read_config, set_reporting, status, uninstall

_IDS = ", ".join(agents.AGENTS)


_TOKEN_RX = re.compile(r"^xtrom_dp_[A-Za-z0-9_-]{32,128}$")
_TOKEN_HELP = (
    "that doesn't look like an Xtrom enrollment token (they start with xtrom_dp_). "  # noqa: S105 — help text
    "Copy it from Connect in the console and try again"
)


def _checked(tok: str) -> str:
    """Refuse anything that isn't shaped like an enrollment token, at install time and without echoing
    it. (A pasted command or a sign-in token used to be stored as-is and fail silently at delivery.)"""
    if not _TOKEN_RX.match(tok):
        raise ValueError(_TOKEN_HELP)
    return tok


def _resolve_install_token(token: str | None, token_stdin: bool) -> str | None:
    """Resolve the reporting token without leaking it into argv or shell history.

    `--token` wins when given (explicit; the caller accepts that argv is visible via
    ps/`/proc/<pid>/cmdline` and lands in history — fine for throwaway CI). Otherwise
    `--token-stdin` reads it off the command line entirely: `XTROM_INSTALL_TOKEN`
    first (CI/automation), then piped stdin, then an interactive no-echo prompt.
    Returns None when neither is supplied (an anonymous local install, no reporting).
    """
    if token:
        return _checked(token.strip())
    if not token_stdin:
        return None
    env = os.environ.get("XTROM_INSTALL_TOKEN", "").strip()
    if env:
        return _checked(env)
    if not sys.stdin.isatty():
        tok = sys.stdin.readline().strip()
        if tok:
            return _checked(tok)
        raise ValueError("--token-stdin: stdin was empty and XTROM_INSTALL_TOKEN is unset")
    import getpass

    tok = getpass.getpass("Paste your Xtrom install token (hidden): ").strip()
    if tok:
        return _checked(tok)
    raise ValueError("--token-stdin: no token entered")


def _self_command() -> str:
    """How to run this CLI again: `xtrom` when that resolves to this launcher, else its path (a venv under
    ~/.xtrom isn't on PATH, and telling someone to run a command that isn't found is worse than a long one)."""
    exe = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.basename(exe) not in ("xtrom", "xtrom.exe"):
        return "xtrom"
    found = shutil.which("xtrom")
    if found and os.path.realpath(found) == os.path.realpath(exe):
        return "xtrom"
    home = os.path.expanduser("~")
    return "~" + exe[len(home) :] if exe.startswith(home + os.sep) else exe


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["hook"]:
        # Invoked by the coding agent: never parse strictly, an unexpected flag must not fail loud.
        return hook_main(argv[1:])
    parser = argparse.ArgumentParser(prog="xtrom")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_install = sub.add_parser("install", help="add Xtrom hooks to your coding agents")
    p_install.add_argument(
        "--agent", default="auto", help=f"auto (agents found on this machine, default), all, or a comma list of: {_IDS}"
    )
    p_install.add_argument("--project", action="store_true")
    p_install.add_argument("--monitor", action="store_true")
    p_install.add_argument(
        "--strict", action="store_true", help="block a tool call whenever the hook can't decide (managed fleets)"
    )
    p_install.add_argument("--url", help="control-plane URL to report to (https)")
    p_install.add_argument(
        "--token",
        help="agent install token from Govern › Connect (stored 0600). "
        "Visible in ps/shell history — prefer --token-stdin outside CI.",
    )
    p_install.add_argument(
        "--token-stdin",
        action="store_true",
        help="read the token off the command line: XTROM_INSTALL_TOKEN, else piped "
        "stdin, else a hidden prompt. Keeps it out of argv and shell history.",
    )
    p_uninstall = sub.add_parser("uninstall", help="remove only Xtrom's hook entries")
    p_uninstall.add_argument("--agent", default="all", help=f"all (default) or a comma list of: {_IDS}")
    p_uninstall.add_argument("--project", action="store_true")
    p_status = sub.add_parser("status", help="what's protected on this machine")
    p_status.add_argument("--agent", default="all", help=f"all (default) or a comma list of: {_IDS}")
    p_status.add_argument("--project", action="store_true")
    p_status.add_argument("--json", action="store_true", help="machine-readable output (the stable contract)")
    p_log = sub.add_parser("log", help="what Xtrom stopped or allowed on this machine (newest first)")
    p_log.add_argument("--all", action="store_true", help="include allowed calls, not only what was stopped")
    p_log.add_argument("--since", help="only the last 30m, 2h, 7d, …")
    p_log.add_argument("--limit", type=int, default=50)
    p_log.add_argument("--json", action="store_true", help="machine-readable output (the stable contract)")
    p_connect = sub.add_parser("connect", help="report decisions to your team's Xtrom console (or --off)")
    p_connect.add_argument("--url", help="your console's API URL (https)")
    p_connect.add_argument(
        "--token", help="install token from Connect in the console. Visible in ps/shell history — prefer --token-stdin"
    )
    p_connect.add_argument(
        "--token-stdin",
        action="store_true",
        help="read the token from XTROM_INSTALL_TOKEN, piped stdin or a hidden prompt",
    )
    p_connect.add_argument("--off", action="store_true", help="stop reporting; decisions stay on this machine")
    p_discover = sub.add_parser("discover")
    p_discover.add_argument("--json", action="store_true")
    sub.add_parser("hook", help="hook entrypoint (invoked by the coding agent)")
    args = parser.parse_args(argv)
    scope = "project" if getattr(args, "project", False) else "user"
    try:
        ids = agents.resolve(args.agent, Path.home(), os.environ) if hasattr(args, "agent") else []
    except ValueError as e:
        print(f"xtrom: {e}", file=sys.stderr)
        return 2
    if args.cmd == "install":
        try:
            token = _resolve_install_token(args.token, args.token_stdin)  # resolve once, not per agent
        except ValueError as e:
            print(f"xtrom: {e}", file=sys.stderr)
            return 2
        labels = []
        for agent in ids:
            label = agents.AGENTS[agent].label
            try:
                path = install(
                    scope,
                    monitor=args.monitor,
                    strict=args.strict,
                    control_plane_url=args.url,
                    token=token,
                    agent=agent,
                )
            except ValueError as e:  # includes malformed JSON: the file is left untouched
                print(f"xtrom: {label}: {e}", file=sys.stderr)
                return 2
            labels.append(label)
            print(f"Hooks added for {label}: {path}")
            if agent == "codex":
                print("  Codex asks you to trust new hooks: open Codex and approve Xtrom in /hooks.")
        cfg = read_config()
        print()
        cmd = _self_command()
        print(
            "\n".join(
                view.install_summary(
                    labels,
                    reporting=bool(cfg.get("control_plane_url") and cfg.get("token")),
                    monitor=cfg.get("mode") == "monitor",
                    cmd=cmd,
                )
            )
        )
        return 0
    if args.cmd == "uninstall":
        for agent in ids:
            if _settings_path(scope, agent=agent).exists():
                print(f"Xtrom hooks removed for {agents.AGENTS[agent].label}: {uninstall(scope, agent=agent)}")
        return 0
    if args.cmd == "status":
        found = set(agents.detected(Path.home(), os.environ))
        rows = [status(scope, agent=a) for a in ids]
        if args.agent == "all":
            rows = [r for r in rows if r["installed"] or r["agent"] in found]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            print("\n".join(view.status_lines(rows, mode=str(read_config().get("mode") or "enforce"))))
        return 0
    if args.cmd == "log":
        try:
            since = view.parse_since(args.since)
        except ValueError as e:
            print(f"xtrom: {e}", file=sys.stderr)
            return 2
        rows = view.read_audit(
            paths().audit, since_s=since, include_allowed=args.all, limit=max(1, min(args.limit, 1000))
        )
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            print("\n".join(view.log_lines(rows, include_allowed=args.all)))
        return 0
    if args.cmd == "connect":
        try:
            if args.off:
                set_reporting(None, None)
                print("Reporting is off. Xtrom keeps deciding on this machine; nothing is sent.")
                return 0
            if not args.url:
                print(
                    "xtrom: connect needs --url (your console's API URL) and a token (--token-stdin)", file=sys.stderr
                )
                return 2
            token = _resolve_install_token(args.token, args.token_stdin or not args.token)
            set_reporting(args.url, token)
        except ValueError as e:
            print(f"xtrom: {e}", file=sys.stderr)
            return 2
        print(f"Reporting to {args.url}: decision metadata only (tool, verdict, reason), never arguments or output.")
        print("Same hooks, same local decisions. `xtrom connect --off` stops reporting.")
        return 0
    if args.cmd == "discover":
        rows = discover_mod.discover_dicts()
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                hints = f" [{'; '.join(row['risk_hints'])}]" if row["risk_hints"] else ""
                print(f"{row['name']}\t{row['transport']}\t{row['command_or_url']}\t{row['source_file']}{hints}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
