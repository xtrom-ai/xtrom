"""``xtrom scan``: review MCP servers before any agent uses them (docs/reference/SCAN.md). Reads MCP configs, judges
each tool definition exactly as the gateway will (toolscan.py), flags risky setup, and writes or checks the lock
file whose hashes the console turns into proposed pins. Mirror of xtrom-sdk-ts/src/local/scan.ts; both reproduce
xtrom-sdk-ts/test/fixtures/scan_golden.json.

Safe by default: it never launches a local server (that runs the server's code), it fetches only over HTTPS (plain
HTTP to loopback only), follows no redirects, caps every response, and never prints header values. Output that
came from a server is untrusted text: control characters are made visible before it reaches a terminal.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .. import __version__
from . import toolscan
from .inventory import server_of

Json = dict[str, Any]
SEVERITIES = ("high", "medium", "low", "info")
LOCK_FILE = "xtrom-tools.lock"
PROJECT_CONFIGS = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
MAX_FILE_BYTES = 8 << 20
MAX_TOOLS_PER_SERVER = 2000
MAX_RESPONSE_BYTES = 4 << 20
MAX_PAGES = 20
FETCH_TIMEOUT_S = 15.0
_LOOPBACK = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$", re.I)
_URL_RX = re.compile(r"^([a-z][a-z0-9+.-]*)://(?:[^/?#@]*@)?([^/?#]+)", re.I)


# Control characters shown as ⟨U+XXXX⟩: C0 except tab and newline, DEL, and C1.
def _is_control(c: str) -> bool:
    o = ord(c)
    return o <= 0x08 or 0x0B <= o <= 0x1F or 0x7F <= o <= 0x9F


RULE_INFO: dict[str, tuple[str, str]] = {
    "tool.hidden_instructions": ("high", "Tool text carries instructions aimed at the model"),
    "tool.hidden_unicode": ("high", "Tool text hides invisible or direction-changing characters"),
    "tool.cross_tool": ("high", "Tool text tries to change how other tools are used"),
    "tool.duplicate_name": ("high", "Server lists the same tool name more than once"),
    "tool.sensitive_path": ("medium", "Tool text names a credential or agent-config path"),
    "tool.unreadable": ("high", "Malformed tool definition (no name, or not valid JSON)"),
    "tool.side_effects": ("info", "Calls have side effects: new definitions need approval"),
    "setup.plain_http": ("high", "Remote server over plain HTTP"),
    "setup.secret_env": ("medium", "Config passes a credential in the environment"),
    "setup.static_auth": ("medium", "Config carries fixed authentication headers"),
    "setup.unpinned_package": ("medium", "Server package isn't pinned to a version"),
    "setup.remote": ("info", "Remote server"),
    "lock.changed_tool": ("high", "Tool definition differs from the lock file"),
    "lock.unlocked_tool": ("medium", "Tool isn't in the lock file"),
    "lock.missing_tool": ("low", "Locked tool is no longer listed"),
    "fetch.failed": ("low", "Couldn't list the server's tools"),
}
_FLAG_RULE = {f: f"tool.{f}" for f in toolscan.TOOL_FLAGS}
LOCK_ABOUT = (
    "Reviewed MCP tool definitions, written by `xtrom scan --lock`. Import it in the Xtrom console "
    "(Coverage, Before deployment) to propose pins: once approved, a gateway trusts exactly these definitions from the "
    "first call and quarantines any other."
)


class ScanError(ValueError):
    """A usage or input problem: the CLI prints it and exits 2."""


def _read_capped(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ScanError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    return path.read_bytes().decode("utf-8", errors="replace")


def server_entries(data: Any) -> list[tuple[str, Json]]:
    """(name, config) for every MCP server a config file names, under the keys the agents use."""
    out: list[tuple[str, Json]] = []
    seen: set[str] = set()
    skip = ("mcpServers", "servers", "mcp_servers")

    def add_from(m: Any) -> None:
        if isinstance(m, dict):
            for name, cfg in m.items():
                if isinstance(cfg, dict) and name not in seen:
                    seen.add(name)
                    out.append((name, cfg))

    def walk(node: Any, depth: int) -> None:
        if depth > 8:
            return
        if isinstance(node, list):
            for n in node:
                walk(n, depth + 1)
            return
        if not isinstance(node, dict):
            return
        for k in skip:
            add_from(node.get(k))
        mcp = node.get("mcp")
        if isinstance(mcp, dict):
            add_from(mcp.get("servers") if mcp.get("servers") is not None else mcp.get("mcpServers"))
        for k, v in node.items():
            if isinstance(v, dict) and k not in skip:
                walk(v, depth + 1)

    walk(data, 0)
    return out


def _url_of(cfg: Json) -> Any:
    for k in ("url", "serverUrl", "httpUrl", "endpoint"):
        if cfg.get(k) is not None:
            return cfg[k]
    return None


def server_label(name: str, cfg: Json) -> str:
    """The label the gateway files this server's pins under: the upstream host for a remote server, else its name."""
    url = _url_of(cfg)
    if isinstance(url, str):
        m = _URL_RX.match(url)
        if m:
            return m.group(2).lower()
    return name


def tools_in(doc: Any) -> list[Any] | None:
    """The tools in a tools/list response, a {"tools": [...]} object or a bare array."""
    if isinstance(doc, list):
        return doc
    if not isinstance(doc, dict):
        return None
    res = doc.get("result")
    if isinstance(res, dict) and isinstance(res.get("tools"), list):
        return res["tools"]
    if isinstance(doc.get("tools"), list):
        return doc["tools"]
    return None


def judge_tools(raw: list[Any]) -> Json:
    """Judge one server's tools; duplicate names are flagged as the gateway flags them."""
    analysed = [toolscan.analyze_tool(t) for t in raw[:MAX_TOOLS_PER_SERVER]]
    count: dict[str, int] = {}
    for a in analysed:
        if a["ok"]:
            count[a["name"]] = count.get(a["name"], 0) + 1
    tools: list[Json] = []
    findings: list[tuple[str, Json]] = []
    unreadable = 0
    done: set[str] = set()
    for a in analysed:
        if not a["ok"]:
            unreadable += 1
            continue
        if a["name"] in done:
            continue
        done.add(a["name"])
        flags = list(a["flags"]) + (["duplicate_name"] if count[a["name"]] > 1 else [])
        tools.append(
            {
                "name": a["name"],
                "hash": a["hash"],
                "flags": sorted(flags),
                "side_effects": toolscan.side_effects(a["name"]),
            }
        )
        findings.extend((a["name"], f) for f in a["findings"])
    tools.sort(key=lambda t: t["name"])
    return {
        "tools": tools,
        "unreadable": unreadable,
        "findings": findings,
        "dups": sorted(n for n, c in count.items() if c > 1),
    }


# ---- fetching a live server (streamable HTTP) ----


def fetch_allowed(url: str) -> bool:
    m = _URL_RX.match(url)
    if not m:
        return False
    scheme = m.group(1).lower()
    return scheme == "https" or (scheme == "http" and bool(_LOOPBACK.match(m.group(2))))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201 — urllib's signature
        raise urllib.error.HTTPError(newurl, code, f"the server redirected (HTTP {code}); not followed", headers, fp)


def _opener() -> urllib.request.OpenerDirector:
    """http(s) only (no file:// or ftp://), the environment's proxy honoured, redirects refused."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(), urllib.request.HTTPHandler(), urllib.request.HTTPSHandler(), _NoRedirect()
    )


def rpc_message(body: str, content_type: str, msg_id: int) -> Json | None:
    """The JSON-RPC message with this id, from a JSON body or an SSE stream."""
    docs: list[Any] = []
    if re.search(r"text/event-stream", content_type, re.I):
        for ev in re.split(r"\r?\n\r?\n", body):
            lines = [ln[5:].removeprefix(" ") for ln in re.split(r"\r?\n", ev) if ln.startswith("data:")]
            if lines:
                try:
                    docs.append(json.loads("\n".join(lines)))
                except ValueError:
                    pass
    else:
        try:
            docs.append(json.loads(body))
        except ValueError:
            return None
    for d in [y for x in docs for y in (x if isinstance(x, list) else [x])]:
        if isinstance(d, dict) and d.get("id") == msg_id and not isinstance(d.get("id"), bool):
            return d
    return None


def fetch_tools(
    url: str, headers: dict[str, str] | None = None, opener: Any = None, timeout: float = FETCH_TIMEOUT_S
) -> list[Any]:
    """List a remote server's tools over streamable HTTP: initialize, initialized, then tools/list (paged). The
    whole tools/list body is decoded with toolscan.loads so every number keeps the value the gateway sees."""
    if not fetch_allowed(url):
        raise ScanError("only https:// servers (or http:// on this machine) are fetched")
    op = opener or _opener()
    state: dict[str, Any] = {"session": "", "id": 0}

    def call(method: str, params: Json | None, notify: bool = False) -> Json | None:
        h = {**(headers or {}), "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if state["session"]:
            h["Mcp-Session-Id"] = str(state["session"])
        msg: Json = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}
        if not notify:
            state["id"] = int(state["id"]) + 1
            msg["id"] = state["id"]
        req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h, method="POST")  # noqa: S310 — scheme checked
        try:
            with op.open(req, timeout=timeout) as res:
                status = res.status
                sid = res.headers.get("Mcp-Session-Id")
                ctype = res.headers.get("Content-Type") or ""
                data = res.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                raise ScanError(f"the server redirected (HTTP {e.code}); not followed") from None
            raise ScanError(f"HTTP {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise ScanError(str(getattr(e, "reason", e))[:200]) from None
        if len(data) > MAX_RESPONSE_BYTES:
            raise ScanError("response too large")
        if sid and re.fullmatch(r"[\x21-\x7e]{1,256}", sid):
            state["session"] = sid
        if notify:
            return None
        if status >= 300:
            raise ScanError(f"HTTP {status}")
        text = data.decode("utf-8", errors="replace")
        reply = rpc_message(text, ctype, int(state["id"]))
        if reply is None:
            raise ScanError(f"no answer to {method}")
        if reply.get("error"):
            err = reply["error"]
            raise ScanError(
                f"{method} failed: {str(err.get('message', 'error') if isinstance(err, dict) else err)[:200]}"
            )
        if method == "tools/list":
            reply = _redecode(text, ctype, int(state["id"])) or reply
        result = reply.get("result")
        return result if isinstance(result, dict) else {}

    call(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "xtrom-scan", "version": __version__},
        },
    )
    call("notifications/initialized", None, notify=True)
    tools: list[Any] = []
    cursor: str | None = None
    for _ in range(MAX_PAGES):
        r = call("tools/list", {"cursor": cursor} if cursor else {})
        if not r or not isinstance(r.get("tools"), list):
            raise ScanError("tools/list returned no tools array")
        tools.extend(r["tools"])
        nxt = r.get("nextCursor")
        if len(tools) >= MAX_TOOLS_PER_SERVER or not isinstance(nxt, str) or not nxt:
            break
        cursor = nxt
    return tools


def _redecode(text: str, ctype: str, msg_id: int) -> Json | None:
    """The tools/list answer again, decoded as Go decodes it (numbers as float64, -0 kept)."""
    bodies = (
        ["\n".join(ln[5:].removeprefix(" ") for ln in re.split(r"\r?\n", ev) if ln.startswith("data:"))
         for ev in re.split(r"\r?\n\r?\n", text)]
        if re.search(r"text/event-stream", ctype, re.I)
        else [text]
    )  # fmt: skip
    for b in bodies:
        try:
            d = toolscan.loads(b)
        except ValueError:
            continue
        for x in d if isinstance(d, list) else [d]:
            if isinstance(x, dict) and x.get("id") == float(msg_id):
                return x
    return None


def config_headers(cfg: Json) -> dict[str, str]:
    """Literal header values from a config; values that reference the environment are left to --header-env."""
    out: dict[str, str] = {}
    for src in (cfg.get("headers"), cfg.get("http_headers")):
        if not isinstance(src, dict):
            continue
        for k, v in src.items():
            if (
                isinstance(v, str)
                and re.fullmatch(r"[A-Za-z0-9-]{1,64}", k)
                and not re.search(r"\$\{|\$[A-Z_]", v)
                and not re.search(r"[\r\n]", v)
            ):
                out[k] = v
    return out


# ---- the scan ----


def _line_of(text: str, name: str) -> int | None:
    needle = json.dumps(name, ensure_ascii=False)
    for i, ln in enumerate(re.split(r"\r?\n", text)):
        if needle in ln or f"[{name}]" in ln or f".{name}]" in ln:
            return i + 1
    return None


def _rel(cwd: Path, p: Path) -> str:
    try:
        return p.resolve().relative_to(cwd.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def _finding(rule: str, **kw: Any) -> Json:
    f = {"rule": rule, "severity": RULE_INFO[rule][0]}
    f.update({k: v for k, v in kw.items() if v is not None})
    return f


def scan(
    cwd: str | Path,
    configs: list[str] | None = None,
    tools: list[str] | None = None,
    fetch: bool = False,
    headers: dict[str, str] | None = None,
    lock: Json | None = None,
    opener: Any = None,
    on_tools: Any = None,
) -> Json:
    base = Path(cwd)
    servers: list[Json] = []
    findings: list[Json] = []

    def add_tools(s: Json, raw: list[Any], line: int | None) -> None:
        if on_tools is not None:
            on_tools(s["label"], raw)  # each server's raw tool list, for `xtrom test`
        j = judge_tools(raw)
        s["tools"], s["listed"] = j["tools"], True
        for tool, f in j["findings"]:
            rule = _FLAG_RULE[f["flag"]]
            msg = f"{RULE_INFO[rule][1]}: {tool}" + (f" ({f['field']})" if f["field"] else "")
            findings.append(
                _finding(rule, server=s["label"], source=s["source"], tool=tool, field=f["field"], message=msg,
                         excerpt=f["excerpt"], line=line)
            )  # fmt: skip
        for tool in j["dups"]:
            findings.append(
                _finding("tool.duplicate_name", server=s["label"], source=s["source"], tool=tool,
                         message=f"{RULE_INFO['tool.duplicate_name'][1]}: {tool}", line=line)
            )  # fmt: skip
        if j["unreadable"]:
            n = j["unreadable"]
            findings.append(
                _finding("tool.unreadable", server=s["label"], source=s["source"], line=line,
                         message=f"{n} tool definition{'s' if n > 1 else ''} can't be read "
                         "(no name, or not valid JSON)")
            )  # fmt: skip
        for t in j["tools"]:
            if t["side_effects"]:
                findings.append(
                    _finding("tool.side_effects", server=s["label"], source=s["source"], tool=t["name"], line=line,
                             message=f"{t['name']}: calls have side effects, "
                             "so a definition nobody approved needs approval to run")
                )  # fmt: skip

    if configs:
        paths = [base / c for c in configs]
    elif tools:
        paths = []
    else:
        paths = [base / c for c in PROJECT_CONFIGS if (base / c).exists()]
    for path in paths:
        text = _read_capped(path)
        try:
            if path.suffix == ".toml":
                import tomllib

                data: Any = tomllib.loads(text)
            else:
                data = json.loads(text)
        except ValueError:
            raise ScanError(f"{_rel(base, path)} isn't valid {'TOML' if path.suffix == '.toml' else 'JSON'}") from None
        for name, cfg in server_entries(data):
            inv = server_of(name, cfg, "scan", "project")
            if not inv:
                continue
            source = _rel(base, path)
            line = _line_of(text, name)
            s: Json = {
                "label": server_label(name, cfg),
                "name": name,
                "source": source,
                "where": inv["where"],
                "transport": inv["transport"],
                "notes": list(inv["notes"]),
                "tools": [],
                "listed": False,
            }
            servers.append(s)
            for n in inv["notes"]:
                rule = f"setup.{n}"
                findings.append(
                    _finding(rule, server=s["label"], source=source, message=f"{RULE_INFO[rule][1]}: {name}", line=line)
                )
            if fetch and inv["where"] == "remote":
                try:
                    hdrs = {**config_headers(cfg), **(headers or {})}
                    add_tools(s, fetch_tools(str(_url_of(cfg)), headers=hdrs, opener=opener), line)
                except ScanError as e:
                    s["error"] = str(e)[:300]
                    findings.append(
                        _finding(
                            "fetch.failed", server=s["label"], source=source, message=f"{name}: {s['error']}", line=line
                        )
                    )

    for spec in tools or []:
        eq = spec.find("=")
        path = base / (spec[eq + 1 :] if eq > 0 else spec)
        label = spec[:eq] if eq > 0 else re.sub(r"\.json$", "", path.name, flags=re.I)
        text = _read_capped(path)
        try:
            doc = toolscan.loads(text)
        except ValueError:
            raise ScanError(f"{_rel(base, path)} isn't valid JSON") from None
        raw = tools_in(doc)
        if raw is None:
            raise ScanError(
                f'{_rel(base, path)} has no tools (expected a tools/list response, {{"tools": [...]}} or an array)'
            )
        found = next((x for x in servers if x["label"] == label), None)
        if found is None:
            found = {
                "label": label, "name": label, "source": _rel(base, path), "where": "local", "transport": "file",
                "notes": [], "tools": [], "listed": False,
            }  # fmt: skip
            servers.append(found)
        add_tools(found, raw, 1 if found["source"] == _rel(base, path) else None)

    if lock:
        _check_lock(lock, servers, findings)
    servers.sort(key=lambda s: (s["label"], s["source"]))
    findings.sort(
        key=lambda f: (SEVERITIES.index(f["severity"]), f["server"], f.get("tool", ""), f["rule"], f.get("field", ""))
    )
    summary = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        summary[f["severity"]] += 1
    return {"scan": 1, "sdk": __version__, "servers": servers, "findings": findings, "summary": summary}


# ---- lock file ----


def build_lock(servers: list[Json], allow_flagged: bool = False) -> tuple[Json, list[str]]:
    lock: Json = {"lockfile": 1, "about": LOCK_ABOUT, "servers": {}}
    refused: list[str] = []
    for s in sorted(servers, key=lambda x: x["label"]):
        if not s["listed"]:
            continue
        tools: Json = {}
        for t in s["tools"]:
            if (t["flags"] and not allow_flagged) or "duplicate_name" in t["flags"]:
                refused.append(f"{s['label']}/{t['name']}")
                continue
            tools[t["name"]] = {"hash": t["hash"], "flags": t["flags"], "side_effects": t["side_effects"]}
        prev = lock["servers"].get(s["label"], {}).get("tools", {})
        lock["servers"][s["label"]] = {"tools": {**prev, **tools}}
    return lock, refused


def lock_text(lock: Json) -> str:
    """Deterministic text: keys in code point order, two-space indent, trailing newline; the TypeScript SDK writes
    the same bytes."""
    return json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def parse_lock(text: str) -> Json:
    try:
        d = json.loads(text)
    except ValueError:
        raise ScanError(f"{LOCK_FILE} isn't valid JSON") from None
    if (
        not isinstance(d, dict)
        or d.get("lockfile") != 1
        or isinstance(d.get("lockfile"), bool)
        or not isinstance(d.get("servers"), dict)
    ):
        raise ScanError(f"{LOCK_FILE} isn't a version 1 lock file")
    for label, s in d["servers"].items():
        if not isinstance(s, dict) or not isinstance(s.get("tools"), dict):
            raise ScanError(f"{LOCK_FILE}: server {label} has no tools")
        for name, t in s["tools"].items():
            if (
                not isinstance(t, dict)
                or not isinstance(t.get("hash"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", t["hash"])
            ):
                raise ScanError(f"{LOCK_FILE}: {label}/{name} has no valid hash")
    return d


def _check_lock(lock: Json, servers: list[Json], findings: list[Json]) -> None:
    for s in servers:
        if not s["listed"]:
            continue
        locked = (lock["servers"].get(s["label"]) or {}).get("tools") or {}
        seen: set[str] = set()
        for t in s["tools"]:
            seen.add(t["name"])
            entry = locked.get(t["name"])
            if not entry:
                findings.append(
                    _finding("lock.unlocked_tool", server=s["label"], source=s["source"], tool=t["name"],
                             message=f"{t['name']} isn't in {LOCK_FILE}")
                )  # fmt: skip
            elif entry["hash"] != t["hash"]:
                findings.append(
                    _finding("lock.changed_tool", server=s["label"], source=s["source"], tool=t["name"],
                             message=f"{t['name']} differs from the definition in {LOCK_FILE}: "
                             "review it, then run xtrom scan --lock")
                )  # fmt: skip
        for name in sorted(locked):
            if name not in seen:
                findings.append(
                    _finding("lock.missing_tool", server=s["label"], source=s["source"], tool=name,
                             message=f"{name} is locked but the server no longer lists it")
                )  # fmt: skip


# ---- output ----


def safe_text(s: str) -> str:
    """Server text is untrusted: make control characters visible so it can't drive the terminal."""
    return "".join(f"⟨U+{ord(c):04X}⟩" if _is_control(c) else c for c in s)


def failed(r: Json, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    bar = SEVERITIES.index(fail_on)
    return any(f["severity"] != "info" and SEVERITIES.index(f["severity"]) <= bar for f in r["findings"])


def text_report(r: Json, fail_on: str) -> list[str]:
    listed = [s for s in r["servers"] if s["listed"]]
    n_tools = sum(len(s["tools"]) for s in listed)
    n = len(r["servers"])
    lines = [
        f"Scanned {n} MCP server{'' if n == 1 else 's'}; "
        f"{n_tools} tool{'' if n_tools == 1 else 's'} from {len(listed)}."
    ]
    for f in r["findings"]:
        if f["severity"] == "info":
            continue
        loc = f"{f['source']}:{f['line']}" if f.get("line") else f["source"]
        lines.append(f"{f['severity'].upper():<6} {safe_text(f['message'])}  [{f['rule']}] {loc}")
        if f.get("excerpt"):
            lines.append(f"       {safe_text(f['excerpt'])}")
    se = sum(1 for f in r["findings"] if f["rule"] == "tool.side_effects")
    if se:
        lines.append(
            f"{se} tool{' has' if se == 1 else 's have'} side effects; "
            "with a gateway, a definition nobody approved needs approval to run."
        )
    if not r["servers"]:
        lines.append("No MCP servers found. Pass --config FILE or --tools LABEL=FILE.")
    elif not listed:
        lines.append(
            "No tool lists read: pass --fetch for remote servers, or --tools LABEL=FILE with a saved tools/list."
        )
    s = r["summary"]
    tail = "" if fail_on == "none" else (f" Failing: findings at or above {fail_on}." if failed(r, fail_on) else "")
    lines.append(f"{s['high']} high, {s['medium']} medium, {s['low']} low.{tail}")
    return lines


_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
_SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def sarif(r: Json) -> Json:
    used = sorted({f["rule"] for f in r["findings"]})
    rules = [
        {
            "id": rid,
            "name": re.sub(r"[._](\w)", lambda m: m.group(1).upper(), rid),
            "shortDescription": {"text": RULE_INFO[rid][1]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[RULE_INFO[rid][0]]},
            "properties": {"security-severity": _SECURITY_SEVERITY[RULE_INFO[rid][0]], "tags": ["security", "mcp"]},
        }
        for rid in used
    ]
    results = []
    for f in r["findings"]:
        loc: Json = {"artifactLocation": {"uri": f["source"]}}
        if f.get("line"):
            loc["region"] = {"startLine": f["line"]}
        fp = hashlib.sha256(
            "\x00".join([f["rule"], f["server"], f.get("tool", ""), f.get("field", "")]).encode()
        ).hexdigest()
        results.append(
            {
                "ruleId": f["rule"],
                "level": _SARIF_LEVEL[f["severity"]],
                "message": {"text": f"{f['message']}: {f['excerpt']}" if f.get("excerpt") else f["message"]},
                "locations": [{"physicalLocation": loc}],
                "partialFingerprints": {"xtrom/v1": fp},
            }
        )
    driver = {
        "name": "xtrom scan",
        "version": r["sdk"],
        "informationUri": "https://github.com/xtrom-ai/xtrom/blob/main/docs/reference/SCAN.md",
        "rules": rules,
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def report_payload(r: Json, lock: Json | None, repo: str, commit: str) -> Json:
    """What ``--report`` sends: counts, labels and hashes only. Never a description, excerpt, header or path."""
    by_rule: dict[str, int] = {}
    for f in r["findings"]:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    tools = {s["label"]: {t["name"]: t["hash"] for t in s["tools"]} for s in r["servers"] if s["listed"]}
    locked = (
        {
            label: {n: {"hash": t["hash"], "flags": t.get("flags", []), "side_effects": t.get("side_effects", False)}
                    for n, t in s["tools"].items()}
            for label, s in lock["servers"].items()
        }
        if lock
        else None
    )  # fmt: skip
    return {
        "repo": repo[:200],
        "commit": commit[:64],
        "sdk": r["sdk"],
        "summary": r["summary"],
        "rules": by_rule,
        "servers": len(r["servers"]),
        "tools": tools,
        "lock": locked,
    }
