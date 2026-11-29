"""What this machine has set up for AI agents, reported to the console (docs/design/LOCAL-INVENTORY.md):
the coding agents installed and whether an Xtrom hook covers each, and the MCP servers their configs name.
Mirror of xtrom-sdk-ts/src/local/inventory.ts; both reproduce the shared inventory golden fixture.

Minimum by design: a remote server is its scheme and host (hosted MCP URLs often carry the credential in
the path), a local one its launcher and, for package launchers, the package name. Never arguments, env
values or key names, headers, query strings or file paths. Risk is sent as fixed codes.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import agents as _agents
from .discover import _read_json, _read_toml

NOTES = ("plain_http", "remote", "secret_env", "static_auth", "unpinned_package")
MAX_SERVERS = 300
# Ingest refuses a record over 32,000 bytes (RECORD_MAX_BYTES); leave room for the envelope fields.
INVENTORY_MAX_BYTES = 30_000
_SECRET_KEY_PARTS = ("token", "secret", "password", "passwd", "api_key", "apikey", "key", "credential", "auth")
_NAME_RX = re.compile(r"[^A-Za-z0-9._@:/-]")
_LAUNCHER_RX = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_NPM_RX = re.compile(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*(@[A-Za-z0-9._^~<>=*-]+)?$", re.I)
_PYPI_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]+\])?((==|>=|<=|~=|@)[A-Za-z0-9._*+-]+)?$")
_IMAGE_RX = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$")
_HOST_RX = re.compile(r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](:\d{1,5})?$")
_LOOPBACK = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$", re.I)
_URL_RX = re.compile(r"^([a-z][a-z0-9+.-]*)://(?:[^/?#@]*@)?([^/?#]*)", re.I)
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--network",
        "-w",
        "--workdir",
        "--entrypoint",
        "-u",
        "--user",
        "--mount",
        "-l",
        "--label",
        "--platform",
        "--add-host",
        "-h",
        "--hostname",
    }
)

Json = dict[str, Any]


def _first(cfg: Json, *keys: str) -> Any:
    for k in keys:
        if cfg.get(k) is not None:
            return cfg[k]
    return None


def _basename(cmd: str) -> str:
    b = re.split(r"[\\/]", cmd.strip())[-1]
    return re.sub(r"\.(exe|cmd|bat)$", "", b, flags=re.I)


def _package_of(launcher: str, args: list) -> tuple[str | None, bool]:
    plain = [a for a in args if isinstance(a, str)]

    def first_free(start: int, skip_values: frozenset = frozenset()) -> str | None:
        i = start
        while i < len(plain):
            a = plain[i]
            if a == "--from" and i + 1 < len(plain):
                return plain[i + 1]
            if a in skip_values:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            return a
        return None

    if launcher in ("npx", "bunx", "pnpx"):
        p = first_free(0, frozenset({"-p", "--package"}))
        if not p or not _NPM_RX.match(p):
            return None, False
        versioned = p.find("@", 1) > 0 if p.startswith("@") else "@" in p
        return p, (not versioned) or bool(re.search(r"@latest$", p, re.I))
    if launcher in ("uvx", "pipx"):
        start = 0
        if launcher == "pipx":
            if "run" not in plain:
                return None, False
            start = plain.index("run") + 1
        p = first_free(start)
        if not p or not _PYPI_RX.match(p):
            return None, False
        return p, not re.search(r"(==|@)", p)
    if launcher in ("docker", "podman"):
        if "run" not in plain:
            return None, False
        p = first_free(plain.index("run") + 1, _DOCKER_VALUE_FLAGS)
        if not p or not _IMAGE_RX.match(p):
            return None, False
        tag = re.search(r":([A-Za-z0-9._-]+)(@|$)", p[p.rfind("/") + 1 :])
        return p, "@sha256:" not in p and (not tag or tag.group(1) == "latest")
    return None, False


def _transport_of(cfg: Json, remote: bool) -> str:
    t = re.sub(r"[^a-z]", "", str(_first(cfg, "transport", "type") or "").lower())
    if t == "stdio":
        return "stdio"
    if t == "sse":
        return "sse"
    if t in ("ws", "websocket"):
        return "ws"
    if t in ("http", "streamablehttp"):
        return "http"
    return "http" if remote else ("stdio" if cfg.get("command") else "unknown")


def server_of(name: Any, cfg: Any, agent: str, scope: str) -> Json | None:
    if not isinstance(cfg, dict):
        return None
    notes: set[str] = set()
    out: Json = {
        "name": _NAME_RX.sub("-", str(name))[:64] or "unnamed",
        "agent": agent,
        "scope": scope,
        "transport": "unknown",
        "where": "local",
        "notes": [],
    }
    url = _first(cfg, "url", "serverUrl", "httpUrl", "endpoint")
    command = cfg.get("command")
    if isinstance(url, str) and re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I):
        m = _URL_RX.match(url)
        scheme, host = (m.group(1).lower(), m.group(2).lower()) if m else ("", "")
        out["where"] = "remote"
        if _HOST_RX.match(host):
            out["host"] = f"{scheme}://{host}"
        if not _LOOPBACK.match(host):
            notes.add("remote")
            if scheme in ("http", "ws"):
                notes.add("plain_http")
        out["transport"] = _transport_of(cfg, True)
    elif isinstance(command, str) and command.strip():
        launcher = _basename(command)
        out["launcher"] = launcher if _LAUNCHER_RX.match(launcher) else "local"
        args = cfg.get("args")
        pkg, unpinned = _package_of(out["launcher"], args if isinstance(args, list) else [])
        if pkg:
            out["package"] = pkg
        if unpinned:
            notes.add("unpinned_package")
        out["transport"] = _transport_of(cfg, False)
    else:
        out["transport"] = _transport_of(cfg, False)
    env = (
        cfg.get("env")
        if isinstance(cfg.get("env"), dict)
        else cfg.get("environment")
        if isinstance(cfg.get("environment"), dict)
        else None
    )
    if env and any(p in str(k).lower() for k in env for p in _SECRET_KEY_PARTS):
        notes.add("secret_env")
    for hk in ("headers", "http_headers"):
        if isinstance(cfg.get(hk), dict) and cfg[hk]:
            notes.add("static_auth")
    if isinstance(cfg.get("bearer_token_env_var"), str):
        notes.add("secret_env")
    out["notes"] = [n for n in NOTES if n in notes]
    return out


def _servers_in(m: Any, agent: str, scope: str, into: list[Json]) -> None:
    if not isinstance(m, dict):
        return
    for name, cfg in m.items():
        s = server_of(name, cfg, agent, scope)
        if s:
            into.append(s)


def _vscode_user_dir(home: Path, env: Mapping[str, str] | None, platform: str) -> Path:
    if platform == "darwin":
        return home / "Library" / "Application Support" / "Code" / "User"
    if platform == "win32":
        return Path((env or {}).get("APPDATA") or home / "AppData" / "Roaming") / "Code" / "User"
    return home / ".config" / "Code" / "User"


def build_inventory(
    home: Path,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    hooked: Callable[[str], bool] | None = None,
) -> Json:
    """The machine's inventory. Reads a handful of small config files; never raises."""
    platform = platform or sys.platform
    if platform.startswith("linux"):
        platform = "linux"
    servers: list[Json] = []

    def d(agent_id: str) -> Path:
        return _agents.AGENTS[agent_id].user_dir(home, env)

    def safe(f: Callable[[], None]) -> None:
        try:
            f()
        except Exception:  # noqa: S110 — one bad config never hides the rest
            pass

    def claude() -> None:
        c = _read_json(home / ".claude.json")
        if isinstance(c, dict):
            _servers_in(c.get("mcpServers"), "claude", "user", servers)
            if isinstance(c.get("projects"), dict):
                for p in c["projects"].values():
                    if isinstance(p, dict):
                        _servers_in(p.get("mcpServers"), "claude", "project", servers)

    def json_map(agent: str, path: Path, key: str) -> Callable[[], None]:
        def f() -> None:
            c = _read_json(path)
            if isinstance(c, dict):
                _servers_in(c.get(key), agent, "user", servers)

        return f

    def codex() -> None:
        c = _read_toml(d("codex") / "config.toml")
        if isinstance(c, dict):
            _servers_in(c.get("mcp_servers"), "codex", "user", servers)

    def vscode() -> None:
        vs = _vscode_user_dir(home, env, platform)
        s = _read_json(vs / "settings.json")
        if isinstance(s, dict) and isinstance(s.get("mcp"), dict):
            _servers_in(s["mcp"].get("servers"), "vscode", "user", servers)
        m = _read_json(vs / "mcp.json")
        if isinstance(m, dict):
            _servers_in(m.get("servers"), "vscode", "user", servers)

    for f in (
        claude,
        json_map("cursor", d("cursor") / "mcp.json", "mcpServers"),
        codex,
        json_map("gemini", d("gemini") / "settings.json", "mcpServers"),
        json_map("windsurf", d("windsurf") / "mcp_config.json", "mcpServers"),
        json_map("copilot", d("copilot") / "mcp-config.json", "mcpServers"),
        vscode,
    ):
        safe(f)

    seen: set[tuple] = set()
    unique: list[Json] = []
    for s in servers:
        k = (s["agent"], s["scope"], s["name"], s.get("host", ""), s.get("launcher", ""), s.get("package", ""))
        if k not in seen:
            seen.add(k)
            unique.append(s)
    unique.sort(
        key=lambda s: (
            s["agent"],
            s["name"],
            s["scope"],
            s.get("host", ""),
            s.get("launcher", ""),
            s.get("package", ""),
        )
    )

    def is_hooked(a: str) -> bool:
        try:
            return bool(hooked and hooked(a))
        except Exception:
            return False

    found = sorted(_agents.detected(home, env))
    return fit_budget([{"agent": a, "hooked": is_hooked(a)} for a in found], unique)


def _size(v: Any) -> int:
    return len(json.dumps(v, separators=(",", ":"), ensure_ascii=False))


def fit_budget(agents: list[Json], servers: list[Json], budget: int = INVENTORY_MAX_BYTES) -> Json:
    """Keep the report within MAX_SERVERS and the ingest record limit. When it must cut, the servers with the
    most setup risks are kept first (then canonical order), and the report says it was truncated. Same rule as
    the TS SDK."""
    if len(servers) <= MAX_SERVERS and _size({"agents": agents, "servers": servers}) <= budget:
        return {"agents": agents, "servers": servers}
    size = _size({"agents": agents, "servers": [], "truncated": True})
    kept: list[int] = []
    for i in sorted(range(len(servers)), key=lambda i: (-len(servers[i]["notes"]), i)):
        add = _size(servers[i]) + (1 if kept else 0)
        if len(kept) < MAX_SERVERS and size + add <= budget:
            kept.append(i)
            size += add
    return {"agents": agents, "servers": [servers[i] for i in sorted(kept)], "truncated": True}


def inventory_fingerprint(inv: Json) -> str:
    """Stable fingerprint: the shipper resends only when this changes (or a day passed). Identical to the TS
    SDK's: both runtimes share one state file, so a machine with both must not see a change that isn't there."""
    return hashlib.sha256(json.dumps(inv, sort_keys=True).encode()).hexdigest()
