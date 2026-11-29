from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]  # Python < 3.11: TOML configs are skipped

_SECRET_KEY_PARTS = ("token", "secret", "password", "passwd", "api_key", "apikey", "key", "credential")


@dataclass
class Server:
    name: str
    transport: str
    command_or_url: str
    source_file: str
    risk_hints: list[str]


def _read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def _read_toml(path: Path) -> Any | None:
    if tomllib is None:
        return None
    try:
        return tomllib.loads(path.read_text())
    except Exception:
        return None


def _risk_hints(cfg: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    url = cfg.get("url") or cfg.get("endpoint")
    if isinstance(url, str) and urlparse(url).scheme in {"http", "https", "wss", "ws"}:
        hints.append("remote URL")
    env = cfg.get("env")
    if isinstance(env, dict):
        keys = [k for k in env if any(part in k.lower() for part in _SECRET_KEY_PARTS)]
        if keys:
            hints.append("secret env keys: " + ", ".join(sorted(keys)))
    return hints


def _server_from(name: str, cfg: Any, source: Path) -> Server | None:
    if not isinstance(cfg, dict):
        return None
    url = cfg.get("url") or cfg.get("endpoint")
    command = cfg.get("command")
    transport = str(cfg.get("transport") or ("http" if url else "stdio" if command else "unknown"))
    command_or_url = str(url or command or "")
    return Server(str(name), transport, command_or_url, str(source), _risk_hints(cfg))


def _extract_servers(data: Any, source: Path) -> list[Server]:
    out: list[Server] = []
    seen: set[tuple[str, str]] = set()

    def add_from_mapping(mapping: Any) -> None:
        if isinstance(mapping, dict):
            for name, cfg in mapping.items():
                server = _server_from(str(name), cfg, source)
                if server and (server.name, server.command_or_url) not in seen:
                    seen.add((server.name, server.command_or_url))
                    out.append(server)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key in ("mcpServers", "servers", "mcp_servers"):
                add_from_mapping(node.get(key))
            mcp = node.get("mcp")
            if isinstance(mcp, dict):
                add_from_mapping(mcp.get("servers") or mcp.get("mcpServers"))
            for value in node.values():
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    return out


def discover(
    *, home: Path | None = None, project_dir: Path | None = None, vscode_settings: Path | None = None
) -> list[Server]:
    home = home or Path.home()
    project_dir = project_dir or Path.cwd()
    candidates = [
        (home / ".claude.json", _read_json),
        (project_dir / ".mcp.json", _read_json),
        (home / ".cursor" / "mcp.json", _read_json),
        (home / ".codex" / "config.toml", _read_toml),
        (vscode_settings or home / "Library" / "Application Support" / "Code" / "User" / "settings.json", _read_json),
        (project_dir / ".vscode" / "mcp.json", _read_json),
    ]
    servers: list[Server] = []
    for path, reader in candidates:
        if not path.exists():
            continue
        data = reader(path)
        if data is not None:
            servers.extend(_extract_servers(data, path))
    return servers


def discover_dicts(**kwargs: Any) -> list[dict[str, Any]]:
    return [asdict(s) for s in discover(**kwargs)]
