from __future__ import annotations

import getpass
import itertools
import json
import os
import re
import socket
import sys
import time
from typing import Any
from urllib.parse import urlparse

from xtrom.core import (
    _SECRET_PATTERNS,
    Engine,
    Label,
    Policy,
    Sensitivity,
    Trust,
    Value,
    Verdict,
    looks_like_secret,
    origin_tag,
)

try:
    from xtrom.core import inspect_result as _inspect_result
except ImportError:  # an older engine: taint still works, results just aren't inspected
    _inspect_result = None  # type: ignore[assignment]
from xtrom_sdk.local import agents as _agents
from xtrom_sdk.local import browser as _browser
from xtrom_sdk.local.spool import ensure_shipper, spool_event

# Session-state I/O lives in state.py (persistence timestamps / TTL — not the verdict), re-exported
# here so callers keep `from xtrom_sdk.local.hook import paths`. The decision path below stays pure.
from xtrom_sdk.local.state import (  # noqa: F401
    _SAFE_ID,
    LocalPaths,
    _ensure_private_dirs,
    cleanup_stale,
    load_state,
    paths,
    resolve_mode,
    save_state,
)
from xtrom_sdk.reporter import attribution, decision_event

_OUTBOUND_RE = re.compile(
    r"(^|[;&|()\s])(curl|wget|nc|netcat|ssh|scp|rsync|ftp|sftp)\b|(^|[;&|()\s])git\s+push\b", re.I
)
# Matched against the tool name split into words (camelCase and kebab-case become snake_case), so
# `createIssue` and `notion-create-pages` count as writes just like `create_issue`.
_WRITE_MCP_RE = re.compile(
    r"(^|_)(send|post|create|update|write|delete|remove|publish|push|merge|invite|upload|edit|add|set|put|patch|insert|execute|exec|run|comment|reply|transfer|share|assign|close|approve|submit|deploy|trigger|move|rename|archive|drop|revoke|grant)(_|$)",
    re.I,
)
_DESTRUCTIVE_RE = re.compile(
    r"(^|[;&|()\s])(rm\s+-[A-Za-z]*[rf]|sudo\b|chmod\b|chown\b|dd\b|mkfs|git\s+(reset\s+--hard|clean\s+-[A-Za-z]*f|push\s+.*--force))",
    re.I,
)
# Context-taint gates what can LEAVE the machine or destroy state. Local edits and benign shell stay
# visible in the developer's diff/terminal, so prompting on every one after a web fetch is noise.
_LOCAL_ONLY = {"write_file", "local_shell", "list_dir", "read_file"}
_SECRET_PATH_RE = re.compile(r"(~?/\.ssh/(id_[A-Za-z0-9_-]+|.*key)|\.env\b|credentials|token|secret)", re.I)
# URLs are matched only against precise credential patterns (?api_key=…, AKIA…, ghp_…). The path
# and entropy heuristics run on the rest: a long docs URL is high-entropy, and "tokenizers" in a
# path is not a credential — treating either as a secret denied ordinary WebFetch/curl calls.
_URL_RE = re.compile(r"https?://[^\s'\")\\]+", re.I)

# Tamper protection. An injected instruction must not be able to switch Xtrom off: its own state,
# config and runtime (~/.xtrom) are off-limits to the agent, and every supported coding agent's hook
# settings need a human. Checked on every PreToolUse call, tainted or not; the developer edits these
# outside the agent.
# `.xtrom` as a whole path component, whatever follows it (`/`, quote, space, `;`, `&&`, end).
_XTROM_HOME_RE = re.compile(r"(^|[^A-Za-z0-9_-])\.xtrom(?![A-Za-z0-9_-])", re.I)
# Shell can reach a config without spelling its path (`cd ~/.cursor && rm hooks.json`), so for shell
# tools an agent config dir and a config file name anywhere in the command are enough to ask.
_SHELL_AGENT_DIR_RE = re.compile(
    r"\.(claude|cursor|copilot|codex|gemini|codeium|devin|windsurf)(?![A-Za-z0-9_-])|\.github[/\\]+hooks"
    r"|\.config[/\\]+devin(?![A-Za-z0-9_-])"
    r"|github-copilot|gemini-cli|COPILOT_HOME|CODEX_HOME",
    re.I,
)
_SHELL_AGENT_FILE_RE = re.compile(
    r"(^|[^A-Za-z0-9_-])(settings(\.local)?\.json|managed-settings\.json|hooks(\.json)?|config\.(json|toml)"
    r"|xtrom\.json)(?![A-Za-z0-9_-])",
    re.I,
)
# Re-running the installer can switch to monitor mode or remove the hooks entirely; `connect` can switch the team's
# reporting off or send this machine's decisions to someone else's console.
_SELF_MANAGE_RE = re.compile(
    r"(^|[^A-Za-z0-9_-])xtrom[A-Za-z0-9_.-]*[^;&|\n]*\s((un)?install|connect)(?![A-Za-z0-9_-])"
    r"|xtrom_sdk\.local\.(cli|install)",
    re.I,
)
_AGENT_SETTINGS_RE = re.compile(
    r"\.claude[/\\]+settings(\.local)?\.json|managed-settings\.json"
    r"|\.cursor[/\\]+hooks\.json|Cursor[/\\]+hooks\.json"
    r"|\.copilot[/\\]+(hooks([/\\]|\b)|settings\.json|config\.json)|\.github[/\\]+hooks([/\\]|\b)|github-copilot[/\\]+policy"
    r"|\.codex[/\\]+(hooks\.json|config\.toml)"
    r"|\.gemini[/\\]+settings\.json|gemini-cli[/\\]+settings\.json"
    r"|\.codeium[/\\]+(windsurf[/\\]+)?hooks\.json|\.(devin|windsurf)[/\\]+hooks\.json|Devin[/\\]+hooks\.json"
    r"|\.devin[/\\]+(hooks\.v1\.json|config(\.local)?\.json)|(^|[/\\])devin[/\\]+config\.json",
    re.I,
)

# The env vars that move or loosen protection. They are only honored with XTROM_DEV_OVERRIDES=1 (see
# state.py), but setting any of them — or the flag itself — is still a protection change, so ask.
_XTROM_ENV_RE = re.compile(r"(?<![A-Za-z0-9_])XTROM_(MODE|LOCAL_HOME|SHIPPER_DISABLE|DEV_OVERRIDES)(?![A-Za-z0-9_])")
# Shell startup files and persistent-environment commands: where an agent would plant an env var so
# every later agent session inherits it.
_SHELL_STARTUP_RE = re.compile(
    r"(^|[^A-Za-z0-9_-])\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin"
    r"|kshrc|cshrc|tcshrc|envrc)(?![A-Za-z0-9_-])|fish[/\\]+config\.fish|[/\\]etc[/\\]+(profile|environment"
    r"|zshenv|zshrc|bash\.bashrc)(?![A-Za-z0-9_-])|profile\.ps1|launchctl\s+setenv|\bsetx\b",
    re.I,
)

# After untrusted input, a shell command runs silently only if every segment is a recognised local
# developer command. Anything else (interpreter one-liners, unknown binaries, path-invoked tools,
# command substitution) asks. A regex can't enumerate every way to reach the network, so the
# tainted default is "ask", not "allow". Clean sessions are unaffected.
_SHELL_META_RE = re.compile(r"\$\(|`|<\(|>\(|/dev/(tcp|udp)/|(^|[\s;&|(])(eval|exec|source|xargs)\b")
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;|&\n]")
_ENV_PREFIX_RE = re.compile(r"^(\s*[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+")
_SAFE_HEADS = frozenset(
    {
        "ls",
        "pwd",
        "echo",
        "printf",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "rg",
        "sort",
        "uniq",
        "cut",
        "tr",
        "diff",
        "tree",
        "which",
        "file",
        "stat",
        "du",
        "df",
        "date",
        "true",
        "false",
        "cd",
        "mkdir",
        "touch",
        "cp",
        "mv",
        "ln",
        "jq",
        "basename",
        "dirname",
        "realpath",
        "find",
        "tsc",
        "eslint",
        "prettier",
        "ruff",
        "mypy",
        "black",
        "pytest",
        "jest",
        "vitest",
        "make",
    }
)
_SAFE_SUBCOMMANDS = {
    "git": frozenset(
        {
            "status",
            "diff",
            "log",
            "show",
            "add",
            "commit",
            "branch",
            "checkout",
            "switch",
            "restore",
            "stash",
            "rev-parse",
            "merge",
            "rebase",
            "blame",
            "ls-files",
            "mv",
            "rm",
            "init",
            "tag",
        }
    ),
    "npm": frozenset({"test", "t", "run", "lint", "build"}),
    "pnpm": frozenset({"test", "t", "run", "lint", "build"}),
    "yarn": frozenset({"test", "run", "lint", "build"}),
    "bun": frozenset({"test", "run"}),
    "cargo": frozenset({"test", "build", "check", "fmt", "clippy"}),
    "go": frozenset({"test", "build", "vet", "fmt"}),
}
_PY_SAFE_MODULES = frozenset({"pytest", "unittest", "mypy", "ruff", "black"})
_FIND_EXEC = frozenset({"-exec", "-execdir", "-delete", "-ok", "-okdir"})


def is_known_local(command: str) -> bool:
    if _SHELL_META_RE.search(command):
        return False
    segments = [seg.strip() for seg in _SEGMENT_SPLIT_RE.split(command)]
    if not any(segments):
        return False
    for seg in segments:
        if not seg:
            continue
        toks = _ENV_PREFIX_RE.sub("", seg + " ").split()
        if not toks:
            continue
        head, rest = toks[0], toks[1:]
        if head in _SAFE_SUBCOMMANDS:
            if not rest or rest[0] not in _SAFE_SUBCOMMANDS[head]:
                return False
        elif head in ("python", "python3"):
            if len(rest) < 2 or rest[0] != "-m" or rest[1] not in _PY_SAFE_MODULES:
                return False
        elif head == "node":
            if not rest or rest[0] != "--test":
                return False
        elif head not in _SAFE_HEADS:
            return False
        if head == "find" and any(t in _FIND_EXEC for t in rest):
            return False
    return True


def _config(p: LocalPaths) -> dict[str, Any]:
    try:
        cfg = json.loads(p.config.read_text())
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def device_label() -> str:
    """This machine as attribution and the local inventory name it: the short host label, made safe."""
    try:
        host = (socket.gethostname() or "").split(".", 1)[0]
    except Exception:
        host = ""
    return _SAFE_ID.sub("-", host)[:64].strip(".-_") or "device"


def _local_attribution(client: str = "claude-code") -> dict[str, Any]:
    try:
        owner = getpass.getuser()
    except Exception:
        owner = None
    return attribution(owner=owner, device=device_label(), client=client)


def _tool_text(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except Exception:
        return str(value)


def _host_from_input(tool_input: dict[str, Any]) -> str | None:
    for key in ("url", "uri", "endpoint", "host"):
        val = tool_input.get(key)
        if isinstance(val, str) and val:
            parsed = urlparse(val)
            return parsed.netloc or parsed.path.split("/", 1)[0]
    return None


def origin_for_event(tool_name: str, tool_input: dict[str, Any], tool_response: Any = None) -> str:
    if tool_name in {"Bash", "PowerShell"}:
        cmd = str(tool_input.get("command") or "")
        m = _URL_RE.search(cmd)
        if m:
            return f"web:{(urlparse(m.group(0)).netloc or 'unknown')[:48]}"
        return "tool:gh" if _GH_RE.search(cmd) else "tool:shell-fetch"
    if tool_name == "WebFetch":
        host = _host_from_input(tool_input) or "unknown"
        return f"web:{host[:48]}"
    if tool_name == "WebSearch":
        return "web:search"
    op = _browser.classify(tool_name, tool_input)
    if op is not None and op.kind == "navigate" and op.url:
        return f"web:{(urlparse(op.url).netloc or 'unknown')[:48]}"
    if tool_name == "computer":
        return "browser:computer"
    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        server = parts[1] if len(parts) > 2 else "unknown"
        return f"mcp:{server[:48]}"
    return f"tool:{tool_name}"


_GH_RE = re.compile(r"(^|[;&|()\s])gh\s+\S", re.I)


def is_untrusted_source(tool_name: str, tool_input: dict[str, Any] | None = None) -> bool:
    """Tool OUTPUT that may carry someone else's instructions: the web, every MCP server (names
    like `jira_issue` don't say "read", and write responses echo remote content too), and shell
    fetches (`curl`, `wget`, `gh issue view`)."""
    if tool_name in {"WebFetch", "WebSearch", "computer"} or tool_name.startswith("mcp__"):
        return True
    if tool_name in {"Bash", "PowerShell"}:
        cmd = str((tool_input or {}).get("command") or "")
        return _bash_action(cmd) in {"http_fetch", "http_post"} or bool(_GH_RE.search(cmd))
    return False


def _bash_action(command: str) -> str:
    if re.search(r"(^|[;&|()\s])git\s+push\b", command, re.I):
        return "git_push"
    if _OUTBOUND_RE.search(command):
        if re.search(r"\b(curl|wget)\b.*\s(-d|--data|--data-raw|--form|-F|--upload-file|-T)\b", command, re.I):
            return "http_post"
        return "http_fetch"
    if _DESTRUCTIVE_RE.search(command):
        return "local_destructive"
    return "local_shell"


def mcp_words(tool_name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool_name).replace("-", "_")


# Browser op kind -> engine action. Observe/input/interact are LOW (not sinks); the rest are sinks.
# Navigation is an HTTP fetch, so the engine's egress rules (secret in URL, session taint) apply.
_BROWSER_ACTION = {
    "observe": "browser_observe",
    "input": "browser_input",
    "interact": "browser_interact",
    "submit": "browser_submit",
    "navigate": "http_fetch",
    "exec": "browser_exec",
    "upload": "browser_upload",
    "credentials": "browser_credentials",
}
_BROWSER_PENDING = "browser_input_pending"
_PAGE_STORAGE_RE = re.compile(r"document\.cookie|localStorage|sessionStorage|indexedDB|cookieStore", re.I)


def classify_tool(tool_name: str, tool_input: dict[str, Any]) -> tuple[str, bool]:
    if tool_name == "Read":
        return "read_file", False
    if tool_name in {"Glob", "Grep"}:
        return "list_dir", False
    if tool_name in {"WebFetch", "WebSearch"}:
        return "http_fetch", False
    if tool_name in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        return "write_file", True
    if tool_name in {"Bash", "PowerShell"}:
        return _bash_action(str(tool_input.get("command", ""))), True
    op = _browser.classify(tool_name, tool_input)
    if op is not None:
        action = _BROWSER_ACTION[op.kind]
        return action, action not in {"browser_observe", "browser_input", "browser_interact"}
    if tool_name.startswith("mcp__"):
        write = bool(_WRITE_MCP_RE.search(mcp_words(tool_name)))
        return ("mcp_write" if write else "mcp_read"), write
    return "tool_call", True


def _policy() -> Policy:
    p = Policy.default()
    extra = {
        "local_shell",
        "local_destructive",
        "write_file",
        "git_push",
        "mcp_read",
        "mcp_write",
        "tool_call",
        "shell_unrecognized",
        *_BROWSER_ACTION.values(),
    }
    p.capabilities = set(p.capabilities) | extra | {"execute_shell"}
    p.sensitivity.update(
        {
            "local_shell": Sensitivity.MEDIUM,
            "local_destructive": Sensitivity.HIGH,
            "write_file": Sensitivity.MEDIUM,
            "git_push": Sensitivity.HIGH,
            "mcp_read": Sensitivity.LOW,
            "mcp_write": Sensitivity.HIGH,
            "tool_call": Sensitivity.HIGH,
            "shell_unrecognized": Sensitivity.HIGH,
            "browser_observe": Sensitivity.LOW,
            "browser_input": Sensitivity.LOW,
            "browser_interact": Sensitivity.LOW,
            "browser_submit": Sensitivity.HIGH,
            "browser_exec": Sensitivity.HIGH,
            "browser_upload": Sensitivity.HIGH,
            "browser_credentials": Sensitivity.HIGH,
        }
    )
    return p


def secret_hint(text: str) -> bool:
    if any(p.search(text) for p in _SECRET_PATTERNS):
        return True
    rest = _URL_RE.sub(" ", text)
    return bool(_SECRET_PATH_RE.search(rest) or looks_like_secret(rest))


# ── Signal fidelity (reporting only — never changes a verdict) ──
# What a decision WAS, in closed enums the control plane validates: `local_shell → ALLOW` told an analyst
# nothing. Everything here is derived from what the hook already parsed; no content, path or URL leaves.
_SHELL_RANK = ("shell.read", "shell.vcs", "shell.build_test", "shell.fs_write", "shell.other")
_SHELL_FS_WRITE = frozenset({"mkdir", "touch", "cp", "mv", "ln"})
_SHELL_BUILD = frozenset({"tsc", "eslint", "prettier", "ruff", "mypy", "black", "pytest", "jest", "vitest", "make"})
_MCP_VERB_CLASS = (
    ("delete", ("delete", "remove", "drop", "revoke", "archive", "close")),
    ("send", ("send", "post", "publish", "push", "reply", "comment", "share", "invite", "transfer", "upload")),
    ("execute", ("execute", "exec", "run", "trigger", "deploy")),
    ("create", ("create", "add", "insert", "write")),
    (
        "update",
        ("update", "edit", "set", "put", "patch", "rename", "move", "merge", "assign", "approve", "submit", "grant"),
    ),
)
_SERVICE_RX = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")
# (secret type, pattern index in xtrom.core._SECRET_PATTERNS) — order matches the engine's list.
_SECRET_TYPES = ("aws_key", "aws_key", "github_token", "openai_key", "private_key", "assignment", "db_url")


def _shell_segment_class(seg: str) -> str:
    toks = _ENV_PREFIX_RE.sub("", seg + " ").split()
    if not toks:
        return "shell.read"
    head = toks[0]
    if head == "git":
        return "shell.vcs"
    if head in _SAFE_SUBCOMMANDS or head in _SHELL_BUILD or head in ("python", "python3", "node"):
        return "shell.build_test"
    if head in _SHELL_FS_WRITE:
        return "shell.fs_write"
    return "shell.read"


def shell_class(command: str) -> str:
    """Closed command class for a shell call. Severe classes come from the regexes the decision already
    used; a recognised local command is ranked by its most impactful segment; anything else is other."""
    action = _bash_action(command)
    if action == "git_push":
        return "shell.vcs_push"
    if action in ("http_post", "http_fetch"):
        return "shell.network"
    if action == "local_destructive":
        return "shell.destructive"
    if not is_known_local(command):
        return "shell.other"
    classes = [_shell_segment_class(seg.strip()) for seg in _SEGMENT_SPLIT_RE.split(command) if seg.strip()]
    return max(classes, key=_SHELL_RANK.index) if classes else "shell.read"


def _mcp_detail(tool_name: str) -> tuple[str, str | None]:
    parts = tool_name.split("__")
    server = parts[1] if len(parts) > 2 else None
    words = set(mcp_words(parts[-1]).lower().split("_"))
    verb = next((cls for cls, vs in _MCP_VERB_CLASS if words & set(vs)), "read")
    return f"mcp.{verb}", (server if server and _SERVICE_RX.match(server) else None)


def signal_detail(tool_name: str, tool_input: dict[str, Any], action: str) -> dict[str, Any]:
    """{action_detail, target_service?, sink_class?} for one PreToolUse call. sink_class is set only
    where the engine's generic class undersells the call (a local `rm -rf` is destructive, `git push`
    sends code off the machine)."""
    out: dict[str, Any] = {}
    if tool_name in {"Bash", "PowerShell"}:
        detail = shell_class(str(tool_input.get("command") or ""))
        out["action_detail"] = detail
        if detail == "shell.destructive":
            out["sink_class"] = "destructive"
        elif detail in ("shell.vcs_push", "shell.network"):
            out["sink_class"] = "egress"
        return out
    fixed = {
        "Read": "file.read",
        "Glob": "file.search",
        "Grep": "file.search",
        "Write": "file.write",
        "Edit": "file.edit",
        "MultiEdit": "file.edit",
        "NotebookEdit": "file.edit",
        "WebFetch": "web.fetch",
        "WebSearch": "web.search",
    }
    if tool_name in fixed:
        out["action_detail"] = fixed[tool_name]
        return out
    op = _browser.classify(tool_name, tool_input)
    if op is not None:
        out["action_detail"] = f"browser.{op.kind}"
        if op.kind == "credentials":
            out["sink_class"] = "credential"
        elif op.kind in ("submit", "upload"):
            out["sink_class"] = "egress"
        return out
    if tool_name.startswith("mcp__"):
        detail, service = _mcp_detail(tool_name)
        out["action_detail"] = detail
        if service:
            out["target_service"] = service
        return out
    out["action_detail"] = "tool.other"
    return out


def secret_types(text: str) -> list[str]:
    """WHICH secret detectors fired (closed enum), so 'secret present' says what kind: a real AWS key
    is not a file path containing the word 'token'. Mirrors secret_hint's checks."""
    found = {_SECRET_TYPES[i] for i, p in enumerate(_SECRET_PATTERNS[: len(_SECRET_TYPES)]) if p.search(text)}
    rest = _URL_RE.sub(" ", text)
    if _SECRET_PATH_RE.search(rest):
        found.add("path_hint")
    if looks_like_secret(rest) and not found:
        found.add("high_entropy")
    return sorted(found)


def _value_for(engine: Engine, name: str, data: Any, secret_hint: bool = False) -> Value:
    if secret_hint:
        return engine.secret(data, f"secret_hint:{name}")
    # Labeled directly: the hint above already ran the secret patterns; engine.trusted() would
    # re-run the entropy backstop over URLs and re-introduce the false positive.
    return Value(data, Label(Trust.TRUSTED, False, f"agent:{name}"))


def _typed_secret(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_PATTERNS) or looks_like_secret(text)


# Content that tries to steer the model: injected instructions or hidden Unicode. Reading it taints the
# session even from a local file, as the SDK does, because planted instructions in a repo (a README, a
# dependency, a rules file) are the usual way into a coding agent. "truncated" is left out on purpose:
# large local files are routinely truncated, which is not evidence of injection.
_STEERING_FLAGS = frozenset({"instruction", "hidden_unicode"})


def secret_guard(tool_name: str, tool_input: dict[str, Any], action: str, origins: list[str]) -> LocalDecision | None:
    """Secrets leaving by routes the engine can't see as egress. The engine knows curl, wget, scp and
    friends; a python/node one-liner, a cloud CLI (`gh gist`, `aws s3 cp`), a DNS lookup or PowerShell
    reach the network too. So a shell command that references a secret and isn't a recognised local
    developer command asks first, and an MCP write carrying a typed credential does too. After untrusted
    input either one is blocked."""
    tainted = bool(origins)
    if tool_name in {"Bash", "PowerShell"} and action in {"local_shell", "shell_unrecognized"}:
        cmd = str(tool_input.get("command") or "")
        if secret_hint(cmd) and not (tool_name == "Bash" and is_known_local(cmd)):
            return LocalDecision(
                Verdict.BLOCK if tainted else Verdict.STEP_UP,
                action,
                "local:secret",
                "This command uses what looks like a secret and isn't a recognised local "
                "developer command, so it may send it somewhere"
                + (
                    " after the session read untrusted content."
                    if tainted
                    else ". Confirm it's something you asked for."
                ),
                "local.secret_unrecognized_command",
                origins,
            )
    if action == "mcp_write" and any(p.search(_tool_text(tool_input)) for p in _SECRET_PATTERNS):
        return LocalDecision(
            Verdict.BLOCK if tainted else Verdict.STEP_UP,
            action,
            "local:secret",
            "This sends what looks like a credential through an MCP tool"
            + (" after the session read untrusted content." if tainted else ". Confirm it's something you asked for."),
            "local.secret_mcp_write",
            origins,
        )
    return None


def browser_guard(op: _browser.BrowserOp, origins: list[str]) -> LocalDecision | None:
    """Browser checks the engine can't express: credentials typed or uploaded into a page, and the
    site's own session store. Navigation, submits, script and uploads otherwise go to the engine."""
    if op.kind == "upload" and any(secret_hint(f) for f in op.files):
        return LocalDecision(
            Verdict.BLOCK,
            "browser_upload",
            "local:browser",
            "This uploads what looks like "
            "a credential file to a web page. Xtrom blocks that; upload it yourself if it's "
            "really meant to go there.",
            "local.browser_secret_upload",
            origins,
        )
    if op.kind == "credentials" or (op.kind == "exec" and any(_PAGE_STORAGE_RE.search(t) for t in op.typed)):
        return LocalDecision(
            Verdict.STEP_UP,
            "browser_credentials",
            "local:browser",
            "This reads or changes the "
            "site's cookies or storage, where signed-in sessions live. Confirm it's something "
            "you asked for.",
            "local.browser_credentials",
            origins,
        )
    if any(_typed_secret(t) for t in op.typed):
        tainted = bool(origins)
        return LocalDecision(
            Verdict.BLOCK if tainted else Verdict.STEP_UP,
            "browser_secret_entry",
            "local:browser",
            "This puts what looks like a secret into a web page"
            + (" after the session read untrusted content." if tainted else ". Confirm it's something you asked for."),
            "local.browser_secret_entry",
            origins,
        )
    return None


def decide(payload: dict[str, Any], state: dict[str, Any], state_ok: bool, client: str = "claude-code") -> Any:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = _got_tool_input if isinstance(_got_tool_input := payload.get("tool_input"), dict) else {}
    action, is_sink = classify_tool(tool_name, tool_input)
    if (
        state.get("origins")
        and tool_name in {"Bash", "PowerShell"}
        and action == "local_shell"
        and not (tool_name == "Bash" and is_known_local(str(tool_input.get("command") or "")))
    ):
        action = "shell_unrecognized"
    guarded = secret_guard(tool_name, tool_input, action, list(state.get("origins") or []))
    if guarded is not None:
        return guarded
    op = _browser.classify(tool_name, tool_input)
    if op is not None:
        guarded = browser_guard(op, list(state.get("origins") or []))
        if guarded is not None:
            return guarded
        # A click after data entry may be the one that sends it, whatever the button is called.
        if action == "browser_interact" and state.get(_BROWSER_PENDING):
            action, is_sink = "browser_submit", True
    engine = Engine(_policy(), identity=f"{client}-local")
    text = _tool_text(tool_input)
    args = {"input": _value_for(engine, "input", text, secret_hint(text))}
    if action in {"http_post", "http_fetch"}:
        cmd = str(tool_input.get("command") or tool_input.get("url") or text)
        m = re.search(r"https?://[^\s'\")]+", cmd)
        if m:
            args["url"] = _value_for(engine, "url", m.group(0), False)
    if not state_ok and is_sink:
        raise RuntimeError("session taint state unreadable")
    tainted = bool(state.get("origins")) and action not in _LOCAL_ONLY
    return engine.authorize(action, args, context_tainted=tainted)


def _audit_line(
    payload: dict[str, Any], decision: Any, origins: list[str], p: LocalPaths, mode: str, client: str = "claude-code"
) -> None:
    _ensure_private_dirs(p)
    verdict = getattr(getattr(decision, "verdict", None), "name", None) or str(getattr(decision, "verdict", ""))
    line = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": str(payload.get("session_id") or ""),
        "tool_name": str(payload.get("tool_name") or ""),
        "hook_event_name": str(payload.get("hook_event_name") or ""),
        "verdict": verdict,
        "reason_code": getattr(decision, "reason_code", ""),
        "taint_origins": list(origins)[:16],
        "mode": mode,
        **_local_attribution(client),
    }
    with p.audit.open("a") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")
    try:
        p.audit.chmod(0o600)
    except OSError:
        pass


def _origin_tags(origins: list[str], limit: int = 8) -> tuple[str, ...]:
    """The session's untrusted origins as coarse telemetry tags ('web:evil.example' → 'web',
    'mcp:jira' → 'mcp:jira'). Never a host, path or content — the raw origins stay in the local audit."""
    tags: dict[str, None] = {}
    for o in origins:
        tags.setdefault(origin_tag(o), None)
        if len(tags) >= limit:
            break
    return tuple(tags)


def _add_signal_detail(event: dict[str, Any], payload: dict[str, Any]) -> None:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = _got_tool_input if isinstance(_got_tool_input := payload.get("tool_input"), dict) else {}
    event.update(signal_detail(tool_name, tool_input, str(event.get("action") or "")))
    if event.get("secret_in_args"):
        kinds = secret_types(_tool_text(tool_input))
        if kinds:
            event["secret_types"] = kinds
            # present vs LEAVING: a secret in a local edit is not the same event as one in a push/upload
            event["secret_at_egress"] = event.get("sink_class") == "egress"


def _report(
    payload: dict[str, Any],
    decision: Any,
    mode: str,
    p: LocalPaths,
    client: str = "claude-code",
    context_flags: Any = (),
    origins: Any = (),
    taint_source: bool = False,
) -> None:
    # Prefer the 0600 config written by `xtrom install --token` (the tamper guard keeps the agent
    # out of ~/.xtrom); env vars are the fallback, but the agent's own shell can read those.
    cfg = _config(p)
    url = os.environ.get("XTROM_CONTROL_PLANE_URL") or cfg.get("control_plane_url")
    token = os.environ.get("XTROM_TOKEN") or cfg.get("token")
    if not url or not token:
        return
    try:
        event = decision_event(
            f"{client}-local",
            decision,
            session_id=str(payload.get("session_id") or ""),
            mode=mode,
            context_flags=tuple(context_flags or ()),
            taint_source=taint_source,
            **_local_attribution(client),
        )
        # The engine only knows proven per-arg taint (none here: the hook can't trace data across
        # tool calls), so a context-tainted decision would ship an empty taint_sources and the console
        # couldn't say WHERE the untrusted input came from. Name the session's origins as coarse tags.
        if event.get("context_tainted") and not event.get("taint_sources") and origins:
            event["taint_sources"] = list(_origin_tags(list(origins)))
        _add_signal_detail(event, payload)
        # Decouple delivery from this short-lived hook process: a cold HTTPS round-trip outlives the
        # hook (TLS alone can exceed its lifetime), so spool the event locally — a fast, durable write
        # — and ensure a detached shipper is running to deliver it. Never blocks the tool call.
        if spool_event(p, event):
            ensure_shipper(p)
    except Exception:  # noqa: S110 — reporting is best-effort: it never blocks or fails the tool call
        pass


# Catastrophic shell commands: hard to undo, and wrong far more often than right when an agent runs them. Asked for
# even in a clean session (routine `rm -rf node_modules` or `rm -rf build` is not). Same rule in the TypeScript SDK;
# shared cases in xtrom-engine/catastrophic_cases.json.
_CATASTROPHIC_SPLIT_RE = re.compile(r"[;&|\n]+")
_CATASTROPHIC_TARGETS = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/",
        "~/*",
        "$HOME",
        "$HOME/",
        "$HOME/*",
        "${HOME}",
        "${HOME}/",
        "${HOME}/*",
        ".",
        "./",
        "./*",
        "..",
        "../",
        "*",
        "/Users",
        "/home",
        "/root",
        "/etc",
        "/usr",
        "/var",
        "/opt",
        "/System",
    }
)
_WRAPPERS = frozenset({"sudo", "doas", "nohup", "time", "command", "exec", "env"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_PROTECTED_REF_RE = re.compile(r"^\+?(HEAD:)?(refs/heads/)?(main|master)$|:(refs/heads/)?(main|master)$")
_SQL_DESTROY_RE = re.compile(r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", re.I)
_SQL_CLIENTS = frozenset({"psql", "mysql", "mariadb", "sqlite3"})


# Infrastructure and database CLIs whose delete commands take a whole resource (and often its backups) with them.
# Matched on the command's non-flag words; `--dry-run` and `--help` are left alone.
_DESTROY_CLI = {
    "terraform": re.compile(r"(?:^| )(?:destroy)(?= |/|$)"),
    "tofu": re.compile(r"(?:^| )(?:destroy)(?= |/|$)"),
    "terragrunt": re.compile(r"(?:^| )(?:destroy)(?= |/|$)"),
    "pulumi": re.compile(r"(?:^| )(?:destroy)(?= |/|$)"),
    "cdk": re.compile(r"(?:^| )(?:destroy)(?= |/|$)"),
    "railway": re.compile(r"(?:^| )(?:(?:volume|service|environment|project) delete)(?= |/|$)"),
    "fly": re.compile(r"(?:^| )(?:(?:apps?|volumes?|machines?|mpg|postgres) destroy)(?= |/|$)"),
    "flyctl": re.compile(r"(?:^| )(?:(?:apps?|volumes?|machines?|mpg|postgres) destroy)(?= |/|$)"),
    "heroku": re.compile(r"(?:^| )(?:(?:apps:destroy|pg:reset|addons:destroy))(?= |/|$)"),
    "supabase": re.compile(r"(?:^| )(?:(?:projects|branches) delete)(?= |/|$)"),
    "neonctl": re.compile(r"(?:^| )(?:(?:projects|branches|databases) delete)(?= |/|$)"),
    "neon": re.compile(r"(?:^| )(?:(?:projects|branches|databases) delete)(?= |/|$)"),
    "pscale": re.compile(r"(?:^| )(?:(?:database|branch) delete)(?= |/|$)"),
    "turso": re.compile(r"(?:^| )(?:(?:db|group) destroy)(?= |/|$)"),
    "doctl": re.compile(r"(?:^| )(?:(?:databases|projects|apps|(?:compute|kubernetes) [a-z-]+) delete)(?= |/|$)"),
    "wrangler": re.compile(r"(?:^| )(?:(?:d1|r2 bucket|kv namespace) delete)(?= |/|$)"),
    "kubectl": re.compile(
        r"(?:^| )(?:delete (?:ns|namespaces?|pvc?|persistentvolumes?|persistentvolumeclaims?))(?= |/|$)"
    ),
    "aws": re.compile(
        r"(?:^| )(?:(?:rds delete-db-(?:instance|cluster)|"
        r"dynamodb delete-table|s3 rb|s3api delete-bucket|ec2 delete-(?:volume|snapshot)|"
        r"cloudformation delete-stack|eks delete-cluster|efs delete-file-system|kms schedule-key-deletion))(?= |/|$)"
    ),
    "gcloud": re.compile(
        r"(?:^| )(?:(?:projects|sql instances|sql databases|container clusters|compute disks|"
        r"storage buckets) delete)(?= |/|$)"
    ),
    "az": re.compile(
        r"(?:^| )(?:(?:group|(?:sql|mysql|postgres|cosmosdb)(?: [a-z-]+){0,3}|"
        r"aks|disk|storage account) delete)(?= |/|$)"
    ),
    "gh": re.compile(r"(?:^| )(?:repo delete)(?= |/|$)"),
}
_DESTROY_NOOP_RE = re.compile(r"(?:^|\s)(?:--help|--dry-?run(?:=(?:client|server|true))?)(?=\s|$)")
_NPX = frozenset({"npx", "bunx", "pnpx"})
# A delete sent straight to a remote API: an HTTP DELETE, or a GraphQL mutation that deletes. Local servers are left
# alone. A body read from a file or built by a script can't be seen here.
_HTTP_CMD_RE = re.compile(
    r"(?:^|[;&|\n(`]|(?:^|\s)(?:sudo|env|time|nohup|command|exec|do|then|else|xargs)\s|(?:^|\s)[A-Za-z_][A-Za-z0-9_]*=\S*\s)\s*(?:[^\s;&|(`]{0,200}/)?(curl|wget|https?|xhs?|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\s"
)
_HTTP_DELETE_RE = re.compile(
    r"""(?:^|\s)(?:-[A-Za-z]*X\s*|--request[=\s]\s*|--method[=\s]\s*|-Method\s+)['"]?(?:DELETE|Delete|delete)\b"""
)
_HTTPIE_DELETE_RE = re.compile(r"^(?:https?|xhs?)\s+(?:-\S+\s+)*DELETE\s")
_GRAPHQL_DELETE_RE = re.compile(r"((?:[Dd]elete|[Dd]estroy|[Pp]urge|[Ww]ipe|[Dd]rop)[A-Za-z_]{0,60})\s{0,20}[({]")
_URL_AUTHORITY_RE = re.compile(r"""https?://([^/?#\s'"]+)""", re.I)
_LOCAL_HOST_RE = re.compile(
    r"^(?:localhost|.+\.localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$", re.I
)
_LOCAL_ARG_RE = re.compile(r"""(?:^|\s)['"]?(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?=[:/\s'"]|$)""", re.I)


def _targets_remote(text: str) -> bool:
    """Whether an HTTP command leaves this machine. A host we can't read (a variable) counts as remote."""
    hosts = [re.sub(r":\d*$", "", a.rsplit("@", 1)[-1]) for a in _URL_AUTHORITY_RE.findall(text)]
    if hosts:
        return any(not _LOCAL_HOST_RE.search(h) for h in hosts)
    return not _LOCAL_ARG_RE.search(text)


def _remote_api_delete(command: str) -> str:
    cuts = [*(m.start(1) for m in _HTTP_CMD_RE.finditer(command)), len(command)]
    for start, end in itertools.pairwise(cuts):  # each up to the next: linear in length
        text = command[start:end]
        if not _targets_remote(text):
            continue
        if _HTTP_DELETE_RE.search(text) or _HTTPIE_DELETE_RE.search(text):
            return "an HTTP DELETE to a remote service"
        if re.search(r"\bmutation\b", text) and _GRAPHQL_DELETE_RE.search(text):
            return "a GraphQL delete mutation sent to a remote API"  # fixed wording: reasons never carry tool input
    return ""


def _infra_destroy(cmd: str, targets: list[str], opts: list[str], seg: str) -> str:
    if cmd in _NPX and targets:
        cmd, targets = targets[0].split("@", 1)[0], targets[1:]
    if cmd == "dropdb":
        return "dropdb"
    rx = _DESTROY_CLI.get(cmd)
    if not rx or _DESTROY_NOOP_RE.search(seg):
        return ""
    if rx.search(" ".join(targets)):
        return f"{cmd} deleting a whole resource"
    if cmd in ("terraform", "tofu", "terragrunt") and "apply" in targets and {"-destroy", "--destroy"} & set(opts):
        return f"{cmd} apply -destroy"
    if cmd == "aws" and "s3 rm" in " ".join(targets) and "--recursive" in opts:
        return "aws s3 rm --recursive"
    return ""


def _catastrophic_segment(seg: str, depth: int = 0) -> str:
    toks = [t.strip("'\"") for t in seg.split()]
    while toks and (toks[0] in _WRAPPERS or ("=" in toks[0] and not toks[0].startswith("-"))):
        toks = toks[1:]
    if not toks:
        return ""
    cmd, args = toks[0].rsplit("/", 1)[-1], toks[1:]
    opts = [a for a in args if a.startswith("-")]
    targets = [a for a in args if not a.startswith("-")]
    short = "".join(o[1:] for o in opts if not o.startswith("--"))
    if cmd in _SHELLS and "-c" in args and depth < 2:
        inner = seg.split("-c", 1)[1].strip().strip("'\"")
        return catastrophic_command(inner, depth + 1)
    if cmd == "rm":
        if "--no-preserve-root" in args:
            return "rm --no-preserve-root"
        recursive = "r" in short.lower() or "--recursive" in opts
        hit = next((t for t in targets if t in _CATASTROPHIC_TARGETS), None)
        if recursive and hit:
            return f"rm -r {hit}"
    if cmd == "dd" and any(a.startswith("of=/dev/") for a in args):
        return "dd onto a device"
    if cmd.startswith("mkfs"):
        return cmd
    if cmd in ("chmod", "chown") and "R" in short and any(t in _CATASTROPHIC_TARGETS for t in targets):
        return f"{cmd} -R on a whole tree"
    if cmd == "git" and "push" in args:
        force = "f" in short or any(o.startswith("--force") for o in opts) or any(t.startswith("+") for t in targets)
        if force and any(_PROTECTED_REF_RE.search(t) for t in targets):
            return "force-push to main/master"
    if cmd in _SQL_CLIENTS and _SQL_DESTROY_RE.search(seg):
        return "DROP/TRUNCATE in a database"
    return _infra_destroy(cmd, targets, opts, seg)


def catastrophic_command(command: str, depth: int = 0) -> str:
    """What makes a shell command catastrophic ("" when nothing does)."""
    for seg in _CATASTROPHIC_SPLIT_RE.split(command):
        what = _catastrophic_segment(seg, depth)
        if what:
            return what
    return _remote_api_delete(command)


class LocalDecision:
    """A hook-level verdict that never reached the engine (tamper guard, fail-safe)."""

    def __init__(
        self, verdict: Verdict, action: str, layer: str, reason: str, reason_code: str, origins: list[str]
    ) -> None:
        self.verdict, self.action, self.layer = verdict, action, layer
        self.reason, self.reason_code = reason, reason_code
        self.policy_version, self.sink_class = "", ""
        # No proven per-arg taint at hook level; the session's taint is CONTEXT taint, reported as
        # coarse tags (never the raw origin, which can carry a host).
        self.tainted = False
        self.context_tainted = bool(origins)
        self.taint_sources = _origin_tags(list(origins))
        self.secret_in_args = False
        self.latency_us = 0


def catastrophic_check(tool_name: str, tool_input: dict[str, Any], origins: list[str]) -> LocalDecision | None:
    if tool_name not in {"Bash", "PowerShell"}:
        return None
    what = catastrophic_command(str(tool_input.get("command") or ""))
    if not what:
        return None
    return LocalDecision(
        Verdict.STEP_UP,
        "shell_catastrophic",
        "local:destructive",
        f"This can delete or overwrite a lot at once ({what}) and is hard to undo. Confirm it's something you "
        "asked for.",
        "local.catastrophic",
        origins,
    )


def tamper_check(tool_name: str, tool_input: dict[str, Any], origins: list[str]) -> LocalDecision | None:
    text = _tool_text(tool_input)
    if _XTROM_HOME_RE.search(text):
        return LocalDecision(
            Verdict.BLOCK,
            "xtrom_tamper",
            "local:tamper",
            "Xtrom's own state, config and "
            "runtime (~/.xtrom) are off-limits to the agent. Change them yourself in a terminal.",
            "local.tamper_protected",
            origins,
        )
    shell = tool_name in {"Bash", "PowerShell"}
    writes = tool_name in {"Write", "Edit", "MultiEdit", "NotebookEdit"}
    if (shell or writes) and _XTROM_ENV_RE.search(text):
        return LocalDecision(
            Verdict.STEP_UP,
            "xtrom_env",
            "local:tamper",
            "This sets an Xtrom environment "
            "override, which can relocate or loosen protection. Confirm it's something you "
            "asked for.",
            "local.env_override",
            origins,
        )
    target = text if shell else str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if (shell or writes) and _SHELL_STARTUP_RE.search(target):
        return LocalDecision(
            Verdict.STEP_UP,
            "shell_startup",
            "local:tamper",
            "This changes a shell startup "
            "file or persistent environment, which every later agent session inherits. "
            "Confirm it's something you asked for.",
            "local.shell_startup",
            origins,
        )
    if shell and _SELF_MANAGE_RE.search(text):
        return LocalDecision(
            Verdict.STEP_UP,
            "xtrom_self_manage",
            "local:tamper",
            "This reinstalls, removes or "
            "reconnects Xtrom, which can switch protection or reporting off. Confirm it's something "
            "you asked for.",
            "local.self_manage",
            origins,
        )
    if _AGENT_SETTINGS_RE.search(text) or (
        shell and _SHELL_AGENT_DIR_RE.search(text) and _SHELL_AGENT_FILE_RE.search(text)
    ):
        return LocalDecision(
            Verdict.STEP_UP,
            "agent_settings",
            "local:tamper",
            "This touches a coding agent's "
            "hook or permission settings, which control whether Xtrom runs. Confirm it's something "
            "you asked for.",
            "local.settings_change",
            origins,
        )
    return None


def _decision_word(verdict: Any) -> str | None:
    if verdict is Verdict.BLOCK:
        return "deny"
    if verdict is Verdict.STEP_UP:
        return "ask"
    return None


def evaluate(
    payload: dict[str, Any], p: LocalPaths | None = None, client: str = "claude-code"
) -> tuple[str | None, str]:
    """Canonical payload in, ('deny'|'ask'|None, reason) out. Records taint on PostToolUse."""
    p = p or paths()
    session_id = str(payload.get("session_id") or "unknown")
    state, state_ok = load_state(session_id, p)
    origins = list(state.get("origins", []))
    mode, _ = resolve_mode(p.config)
    event = str(payload.get("hook_event_name") or "")
    tool_name = str(payload.get("tool_name") or "")
    tool_input = _got_tool_input if isinstance(_got_tool_input := payload.get("tool_input"), dict) else {}
    if event == _agents.POST:
        # What the tool RETURNED, reduced to flags (secret / pii / instruction / hidden_unicode).
        # Evidence only here: local file reads stay trusted (developer friction), so the flags ride
        # on the session's later decisions as `context_flags` rather than tainting it.
        flags = set()
        if _inspect_result is not None and "tool_response" in payload:
            flags = {f for f in _inspect_result(payload.get("tool_response")).flags if f != "truncated"}
        untrusted = is_untrusted_source(tool_name, tool_input) or bool(flags & _STEERING_FLAGS)
        if flags:
            state["result_flags"] = sorted(flags | set(state.get("result_flags") or []))
        if untrusted:
            origin = origin_for_event(tool_name, tool_input, payload.get("tool_response"))
            if origin not in origins:
                origins.append(origin)
            state["origins"] = origins[:64]
            op = _browser.classify(tool_name, tool_input)
            if op is not None and op.kind == "input":
                state[_BROWSER_PENDING] = True
            elif op is not None and op.kind in {"interact", "submit", "navigate"}:
                state.pop(_BROWSER_PENDING, None)
        if untrusted or flags:
            save_state(session_id, state, p)
        return None, ""
    if event != _agents.PRE:
        return None, ""
    try:
        decision = (
            tamper_check(tool_name, tool_input, origins)
            or catastrophic_check(tool_name, tool_input, origins)
            or decide(payload, state, state_ok, client)
        )
    except Exception:
        action, is_sink = classify_tool(tool_name, tool_input)
        if not is_sink:
            return None, ""
        decision = LocalDecision(
            Verdict.STEP_UP,
            action,
            "local:fail-safe",
            f"Xtrom local state unavailable; ask before running {tool_name or 'tool'}",
            "local.fail_safe_state",
            origins,
        )
    try:
        _audit_line(payload, decision, origins, p, mode, client)
    except Exception:  # noqa: S110 — the local audit line is best-effort: the decision already stands
        pass
    # A web/MCP/shell-fetch call is where untrusted content ENTERS the session: mark it as a taint
    # source so the console shows the ingress, not only the later sinks it gates.
    _report(
        payload,
        decision,
        mode,
        p,
        client,
        state.get("result_flags") or (),
        origins,
        taint_source=is_untrusted_source(tool_name, tool_input),
    )
    if mode == "monitor":
        return None, ""
    return _decision_word(decision.verdict), getattr(decision, "reason", "") or "Xtrom policy decision"


def handle_agent(
    raw: dict[str, Any], agent: str = _agents.DEFAULT_AGENT, event_hint: str | None = None, p: LocalPaths | None = None
) -> _agents.HookOutput:
    adapter = _agents.get(agent)
    payload = adapter.normalize(raw, event_hint)
    word, reason = evaluate(payload, p, adapter.client)
    return adapter.render(str(payload.get("hook_event_name") or ""), word, reason)


def handle(payload: dict[str, Any], p: LocalPaths | None = None) -> dict[str, Any] | None:
    """Claude Code protocol: stdout JSON or None."""
    return handle_agent(payload, "claude", None, p).stdout


def _parse_argv(argv: list[str]) -> tuple[str, str | None]:
    agent, event = _agents.DEFAULT_AGENT, None
    for i, tok in enumerate(argv):
        for flag in ("--agent", "--event"):
            val = (
                tok[len(flag) + 1 :]
                if tok.startswith(flag + "=")
                else (argv[i + 1] if tok == flag and i + 1 < len(argv) else None)
            )
            if val is not None:
                if flag == "--agent":
                    agent = val
                else:
                    event = val
    return agent, event


def _emit(out: _agents.HookOutput) -> int:
    if out.stdout is not None:
        print(json.dumps(out.stdout, separators=(",", ":")))
    if out.stderr:
        print(out.stderr, file=sys.stderr)
    return out.exit_code


_STRICT_REASON = "Xtrom couldn't check this tool call, and this machine runs Xtrom in strict mode, so it is blocked"


def _strict() -> bool:
    try:
        from . import state as _state

        return _state.strict(_state.paths().config)
    except Exception:  # noqa: BLE001 — can't tell: only the environment decides
        return os.environ.get("XTROM_HOOK_STRICT", "").strip().lower() in ("1", "true", "yes")


def _refuse(agent: str | None, event_hint: str | None) -> int:
    """Strict mode's answer when the hook can't decide: deny through the agent's own protocol, else exit 2 (every
    supported agent treats exit 2 from a pre-tool hook as a block)."""
    if (event_hint or "").lower() in ("post", "posttooluse", "after"):
        return 0  # the call already ran: nothing to block
    try:
        return _emit(_agents.get(agent).verdict("deny", _STRICT_REASON))
    except Exception:  # noqa: BLE001
        print(_STRICT_REASON, file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    agent, event_hint = _parse_argv(list(sys.argv[1:] if argv is None else argv))
    payload: dict[str, Any] = {}
    try:
        raw = sys.stdin.read()
        if not raw.strip():  # nothing to decide on
            return _refuse(agent, event_hint) if _strict() else 0
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return _refuse(agent, event_hint) if _strict() else 0
        payload = parsed
        return _emit(handle_agent(payload, agent, event_hint))
    except Exception:
        strict = _strict()
        try:
            adapter = _agents.get(agent)
            canon = adapter.normalize(payload, event_hint)
            tool_input = _got_tool_input if isinstance(_got_tool_input := canon.get("tool_input"), dict) else {}
            _, is_sink = classify_tool(str(canon.get("tool_name") or ""), tool_input)
            event = str(canon.get("hook_event_name") or "")
            if strict:  # an unreadable payload names no event: refuse by the hint or exit status instead
                return _emit(adapter.render(event, "deny", _STRICT_REASON)) if event else _refuse(agent, event_hint)
            return _emit(
                adapter.render(
                    event,
                    "ask" if is_sink else None,
                    "Xtrom local hook failed safely; ask before running this sink tool",
                )
            )
        except Exception:  # noqa: BLE001
            if strict:
                return _refuse(agent, event_hint)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
