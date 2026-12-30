"""Coding-agent adapters for the local hook.

One decision engine (hook.py) protects every supported coding agent. An adapter is the only place
that knows an agent's hook protocol:

* where its hook config lives (user and project scope) and how our entry is shaped there,
* how its PreToolUse/PostToolUse payload maps onto the canonical payload the engine reads,
* how a verdict is written back so the agent enforces it.

Canonical payload: ``{"hook_event_name": PRE|POST, "session_id", "tool_name", "tool_input",
"tool_response"}`` with tool names ``Bash, Read, Write, Edit, Grep, Glob, WebFetch, WebSearch`` and
``mcp__<server>__<tool>``.

Fail-closed rules shared by every adapter:
* "ask" becomes "deny" where the agent can't pause for a human (Codex, Cursor, Gemini, Windsurf).
* The launcher turns a crashed or missing runtime into exit 2, which every agent here treats as a block.

To add an agent: subclass ``Adapter``, implement the protocol hooks, append it to ``_ADAPTERS``, and
mirror it in xtrom-sdk-ts/src/local/agents.ts (the parity test compares the two).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

PRE, POST = "PreToolUse", "PostToolUse"
# Our entries are recognised by a marker argument on the hook command (schema-clean: no custom keys
# that a strict config validator could reject). Each runtime owns only its own entries.
MARKER_PY = "--managed-by=xtrom-sdk-local"
MARKER_TS = "--managed-by=xtrom-sdk-ts"

Json = dict[str, Any]
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>)]+", re.I)


@dataclass(frozen=True)
class HookCommand:
    """How the agent should start the hook. `argv` is the exec form; `line` the shell-string form."""

    argv: tuple[str, ...]

    @property
    def line(self) -> str:
        if os.name == "nt":
            return subprocess.list2cmdline(self.argv)
        return " ".join(shlex.quote(a) for a in self.argv)


@dataclass
class HookOutput:
    stdout: Json | None = None
    exit_code: int = 0
    stderr: str = ""


def _obj(value: Any) -> Json:
    """Tool arguments as a dict. Some agents send them JSON-encoded."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return {"input": value}
    if isinstance(value, dict):
        return value
    return {} if value is None else {"input": value}


def mcp_name(server: str, tool: str) -> str:
    return f"mcp__{server or 'unknown'}__{tool or 'tool'}"


class Adapter:
    id: ClassVar[str]
    label: ClassVar[str]
    client: ClassVar[str]  # attribution recorded on every decision
    detect: ClassVar[tuple[str, ...]]  # dir under $HOME whose presence means "installed"
    user_config: ClassVar[tuple[str, ...]]
    project_config: ClassVar[tuple[str, ...]]
    events: ClassVar[tuple[tuple[str, str], ...]]  # (native event, canonical event)
    can_ask: ClassVar[bool] = False
    tool_map: ClassVar[dict[str, str]] = {}
    owns_file: ClassVar[bool] = False  # config file exists only for Xtrom (delete when empty)
    home_env: ClassVar[str | None] = None  # env var that relocates the agent's user dir (detect[0])

    def user_dir(self, home: Path, env: Mapping[str, str] | None = None) -> Path:
        """The agent's user-level dir. `env` is consulted only for the real home (tests pass none), so
        a relocated agent (COPILOT_HOME, CODEX_HOME) gets hooks where it actually reads them."""
        if env and self.home_env and env.get(self.home_env):
            return Path(env[self.home_env]).expanduser()
        return home.joinpath(*self.detect)

    def config_path(self, scope: str, home: Path, project_dir: Path, env: Mapping[str, str] | None = None) -> Path:
        if scope not in {"user", "project"}:
            raise ValueError("scope must be 'user' or 'project'")
        if scope == "project":
            return project_dir.joinpath(*self.project_config)
        return self.user_dir(home, env).joinpath(*self.user_config[len(self.detect) :])

    # ---- protocol: input
    def tool_name(self, name: str, tool_input: Json, raw: Json) -> str:
        return self.tool_map.get(name, name)

    def normalize(self, raw: Json, event_hint: str | None = None) -> Json:
        tool_input = _obj(raw["tool_input"] if "tool_input" in raw else raw.get("toolArgs"))
        name = self.tool_name(str(raw.get("tool_name") or raw.get("toolName") or ""), tool_input, raw)
        if name == "WebFetch" and "url" not in tool_input:
            m = _URL_IN_TEXT.search(json.dumps(tool_input, default=str))
            if m:
                tool_input = {**tool_input, "url": m.group(0)}
        return {
            "hook_event_name": self.canonical_event(str(raw.get("hook_event_name") or ""), event_hint),
            "session_id": raw.get("session_id") or raw.get("sessionId") or raw.get("conversation_id"),
            "cwd": next(
                (v for k in ("cwd", "workingDirectory", "workspace_root") if isinstance(v := raw.get(k), str)), ""
            ),
            "tool_name": name,
            "tool_input": tool_input,
            "tool_response": next(
                (raw[k] for k in ("tool_response", "tool_output", "tool_result", "toolResult") if k in raw), None
            ),
        }

    def canonical_event(self, native: str, hint: str | None) -> str:
        for name, canonical in self.events:
            if native and native == name:
                return canonical
        h = (hint or "").lower()
        return PRE if h == "pre" else POST if h == "post" else native

    # ---- protocol: output
    def render(self, event: str, decision: str | None, reason: str = "") -> HookOutput:
        """decision is "deny", "ask" or None (no objection)."""
        if event != PRE or decision is None:
            return HookOutput()
        if decision == "ask" and not self.can_ask:
            decision, reason = "deny", self._no_ask(reason)
        return self.verdict(decision, reason)

    def verdict(self, decision: str, reason: str) -> HookOutput:
        return HookOutput(
            {
                "hookSpecificOutput": {
                    "hookEventName": PRE,
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason,
                }
            }
        )

    def _no_ask(self, reason: str) -> str:
        return (
            f"{reason.rstrip('.')}. {self.label} can't pause for your approval, so Xtrom blocked it. "
            "If you intended this, run it yourself in a terminal."
        )

    # ---- protocol: config
    def prepare(self, data: Json) -> None:
        """Top-level keys the config needs besides `hooks`."""

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        raise NotImplementedError


# Devin Desktop's tool names (docs.devin.ai, hooks). Devin also runs the hooks in Claude Code's settings, so the
# Claude adapter reads them too: a Devin "exec" must be judged as the shell command it is, not as an unknown tool.
DEVIN_TOOLS = {
    "exec": "Bash",
    "read": "Read",
    "write": "Write",
    "edit": "Edit",
    "apply_patch": "Edit",
    "grep": "Grep",
    "glob": "Glob",
    "webfetch": "WebFetch",
    "websearch": "WebSearch",
}


class ClaudeCode(Adapter):
    id, label, client = "claude", "Claude Code", "claude-code"
    detect = (".claude",)
    user_config = project_config = (".claude", "settings.json")
    events = ((PRE, PRE), (POST, POST))
    can_ask = True
    tool_map = DEVIN_TOOLS  # Claude Code's own names are capitalised, so they never collide

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        return {
            "matcher": "*",
            "hooks": [{"type": "command", "command": cmd.argv[0], "args": list(cmd.argv[1:]), "timeout": 10}],
        }


class CopilotCLI(Adapter):
    """GitHub Copilot CLI (also VS Code's Copilot agent host). Native camelCase events, so the payload
    is camelCase with runtime tool names; MCP tools surface as `<server>-<tool>`."""

    id, label, client = "copilot", "GitHub Copilot CLI", "copilot-cli"
    detect = (".copilot",)
    user_config = (".copilot", "hooks", "xtrom.json")
    project_config = (".github", "hooks", "xtrom.json")
    events = (("preToolUse", PRE), ("postToolUse", POST))
    can_ask = True
    owns_file = True
    home_env = "COPILOT_HOME"
    tool_map = {
        "bash": "Bash",
        "powershell": "Bash",
        "view": "Read",
        "create": "Write",
        "edit": "Edit",
        "str_replace_editor": "Edit",
        "apply_patch": "Edit",
        "grep": "Grep",
        "rg": "Grep",
        "glob": "Glob",
        "web_fetch": "WebFetch",
        "web_search": "WebSearch",
    }

    def tool_name(self, name: str, tool_input: Json, raw: Json) -> str:
        if name in self.tool_map:
            return self.tool_map[name]
        # Built-ins are snake_case; MCP tools are "<server>-<tool>" (github-mcp-server-get_me).
        if "-" in name and not name.startswith("mcp__"):
            server, _, tool = name.rpartition("-")
            return mcp_name(server, tool)
        return name

    def prepare(self, data: Json) -> None:
        data.setdefault("version", 1)

    def verdict(self, decision: str, reason: str) -> HookOutput:
        # Cloud agent treats "ask" as deny on its own; the CLI prompts.
        return HookOutput({"permissionDecision": decision, "permissionDecisionReason": reason})

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        return {"type": "command", "command": cmd.line, "timeoutSec": 10}


class Cursor(Adapter):
    id, label, client = "cursor", "Cursor", "cursor"
    detect = (".cursor",)
    user_config = project_config = (".cursor", "hooks.json")
    events = (("preToolUse", PRE), ("postToolUse", POST))
    tool_map = {
        "Shell": "Bash",
        "Read": "Read",
        "Write": "Write",
        "Edit": "Edit",
        "StrReplace": "Edit",
        "MultiEdit": "Edit",
        "Delete": "Edit",
        "Grep": "Grep",
        "Glob": "Glob",
        "LS": "Glob",
        "WebFetch": "WebFetch",
        "WebSearch": "WebSearch",
    }

    def tool_name(self, name: str, tool_input: Json, raw: Json) -> str:
        if name.startswith("MCP:"):
            return mcp_name(str(raw.get("server_name") or "cursor"), name[4:])
        return self.tool_map.get(name, name)

    def render(self, event: str, decision: str | None, reason: str = "") -> HookOutput:
        # preToolUse is installed failClosed, where "no output" also blocks: always answer.
        if event == PRE and decision is None:
            return HookOutput({"permission": "allow"})
        return super().render(event, decision, reason)

    def verdict(self, decision: str, reason: str) -> HookOutput:
        return HookOutput({"permission": "deny", "user_message": reason, "agent_message": reason})

    def prepare(self, data: Json) -> None:
        data.setdefault("version", 1)

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        e: Json = {"command": cmd.line, "timeout": 10}
        if canonical_event == PRE:
            e["failClosed"] = True
        return e


class CodexCLI(Adapter):
    """OpenAI Codex CLI. Claude-shaped protocol, but "ask" is unsupported (Codex marks the hook failed
    and runs the tool), so it must never be emitted. New hooks need a one-time trust in /hooks."""

    id, label, client = "codex", "OpenAI Codex CLI", "codex"
    detect = (".codex",)
    user_config = project_config = (".codex", "hooks.json")
    events = ((PRE, PRE), (POST, POST))
    tool_map = {"apply_patch": "Edit"}
    home_env = "CODEX_HOME"

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        return {
            "hooks": [{"type": "command", "command": cmd.line, "timeout": 10, "statusMessage": "Xtrom policy check"}]
        }


class GeminiCLI(Adapter):
    id, label, client = "gemini", "Gemini CLI", "gemini-cli"
    detect = (".gemini",)
    user_config = project_config = (".gemini", "settings.json")
    events = (("BeforeTool", PRE), ("AfterTool", POST))
    tool_map = {
        "run_shell_command": "Bash",
        "read_file": "Read",
        "read_many_files": "Read",
        "write_file": "Write",
        "replace": "Edit",
        "edit": "Edit",
        "list_directory": "Glob",
        "glob": "Glob",
        "search_file_content": "Grep",
        "grep": "Grep",
        "web_fetch": "WebFetch",
        "google_web_search": "WebSearch",
    }

    def tool_name(self, name: str, tool_input: Json, raw: Json) -> str:
        if name in self.tool_map:
            return self.tool_map[name]
        if name.startswith("mcp_") and not name.startswith("mcp__"):
            server, _, tool = name[4:].partition("_")
            return mcp_name(server, tool)
        return name

    def verdict(self, decision: str, reason: str) -> HookOutput:
        return HookOutput({"decision": "deny", "reason": reason})

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        return {
            "matcher": "*",
            "hooks": [
                {
                    "type": "command",
                    "command": cmd.line,
                    "name": "xtrom",
                    "timeout": 10000,
                    "description": "Xtrom runtime firewall",
                }
            ],
        }


class Windsurf(Adapter):
    """Windsurf Cascade before its move to Devin Desktop (which has its own adapter below). One event per action
    kind; the only way to block is exit 2 with the reason on stderr."""

    id, label, client = "windsurf", "Windsurf", "windsurf"
    detect = (".codeium", "windsurf")
    user_config = (".codeium", "windsurf", "hooks.json")
    project_config = (".windsurf", "hooks.json")
    events = (
        ("pre_run_command", PRE),
        ("pre_read_code", PRE),
        ("pre_write_code", PRE),
        ("pre_mcp_tool_use", PRE),
        ("post_run_command", POST),
        ("post_mcp_tool_use", POST),
    )
    _tools = {"run_command": "Bash", "read_code": "Read", "write_code": "Edit", "mcp_tool_use": "mcp"}

    def normalize(self, raw: Json, event_hint: str | None = None) -> Json:
        action = str(raw.get("agent_action_name") or "")
        info = _got_tool_info if isinstance(_got_tool_info := raw.get("tool_info"), dict) else {}
        tool = self._tools.get(action.split("_", 1)[-1], "")
        if tool == "Bash":
            tool_input: Json = {"command": str(info.get("command_line") or ""), "cwd": info.get("cwd")}
        elif tool == "mcp":
            tool = mcp_name(str(info.get("mcp_server_name") or ""), str(info.get("mcp_tool_name") or ""))
            tool_input = _obj(info.get("mcp_tool_arguments"))
        else:
            tool_input = {k: info[k] for k in ("file_path", "edits") if k in info}
        return {
            "hook_event_name": self.canonical_event(action, event_hint),
            "session_id": raw.get("trajectory_id") or raw.get("execution_id"),
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_response": info.get("mcp_result"),
        }

    def verdict(self, decision: str, reason: str) -> HookOutput:
        return HookOutput(None, 2, reason)

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        return {"command": cmd.line, "show_output": False}


class Devin(Adapter):
    """Devin Desktop (formerly Windsurf) and the Devin CLI: PreToolUse / PostToolUse with Claude-style payloads and
    lowercase tool names. Hooks sit under a "hooks" key in ~/.config/devin/config.json or .devin/config.json; a
    pre-hook blocks by exiting 2 with the reason on stderr. It can't pause for a person here, so "ask" becomes deny.
    """

    id, label, client = "devin", "Devin Desktop", "devin"
    detect = (".config", "devin")
    user_config = (".config", "devin", "config.json")
    project_config = (".devin", "config.json")
    events = ((PRE, PRE), (POST, POST))
    tool_map = DEVIN_TOOLS

    def verdict(self, decision: str, reason: str) -> HookOutput:
        return HookOutput(None, 2, reason)

    def entry(self, canonical_event: str, cmd: HookCommand) -> Json:
        # The matcher is a regular expression on the tool name here (".*": every tool), not a glob.
        return {"matcher": ".*", "hooks": [{"type": "command", "command": cmd.line, "timeout": 10}]}


_ADAPTERS: tuple[Adapter, ...] = (ClaudeCode(), CopilotCLI(), Cursor(), CodexCLI(), GeminiCLI(), Windsurf(), Devin())
AGENTS: dict[str, Adapter] = {a.id: a for a in _ADAPTERS}
DEFAULT_AGENT = "claude"


def get(agent_id: str | None) -> Adapter:
    """Unknown ids fall back to Claude Code so a hook invoked with a stray flag still enforces."""
    return AGENTS.get(str(agent_id or DEFAULT_AGENT).lower(), AGENTS[DEFAULT_AGENT])


def detected(home: Path, env: Mapping[str, str] | None = None) -> list[str]:
    return [a.id for a in _ADAPTERS if a.user_dir(home, env).is_dir()]


# Names people type for an agent (its product name or CLI), mapped to the id. Same in the TypeScript SDK.
ALIASES = {
    "claude-code": "claude",
    "copilot-cli": "copilot",
    "github-copilot": "copilot",
    "codex-cli": "codex",
    "openai-codex": "codex",
    "gemini-cli": "gemini",
    "devin-desktop": "devin",
    "devin-cli": "devin",
}


def resolve(spec: str | None, home: Path, env: Mapping[str, str] | None = None) -> list[str]:
    """`auto` → agents found on this machine (Claude Code if none); `all` → every adapter; otherwise a
    comma list. Unknown ids raise, so a typo never silently protects nothing."""
    spec = (spec or "auto").strip().lower()
    for alias, aid in ALIASES.items():  # the names people type: "claude-code", "copilot-cli", …
        spec = ",".join(aid if s.strip() == alias else s for s in spec.split(","))
    if spec == "auto":
        return detected(home, env) or [DEFAULT_AGENT]
    if spec == "all":
        return list(AGENTS)
    ids = list(dict.fromkeys(s.strip() for s in spec.split(",") if s.strip()))
    unknown = [i for i in ids if i not in AGENTS]
    if unknown or not ids:
        raise ValueError(
            f"unknown agent {', '.join(unknown) or repr(spec)}; choose from {', '.join(AGENTS)}, auto or all"
        )
    return ids


# ---------------------------------------------------------------- config entries (runtime-neutral)


def commands_in(entry: Any) -> list[list[str]]:
    """Each hook command inside one entry (flat or matcher-group form), as argv token lists."""
    if not isinstance(entry, dict):
        return []
    out: list[list[str]] = []
    nested: list[Any] = _got_hooks if isinstance(_got_hooks := entry.get("hooks"), list) else []
    for h in (entry, *nested):
        if not isinstance(h, dict):
            continue
        for key in ("command", "bash"):
            if isinstance(h.get(key), str):
                args = [str(a) for a in h["args"]] if isinstance(h.get("args"), list) else []
                try:
                    out.append((shlex.split(h[key]) if not args else [h[key]]) + args)
                except ValueError:
                    out.append([h[key], *args])
                break
    return out


def is_ours(entry: Any, marker: str) -> bool:
    return any(marker in argv for argv in commands_in(entry))


def hook_script(argv: list[str]) -> str | None:
    """The file our command runs: the launcher under /bin/sh, else the executable itself."""
    if len(argv) >= 2 and argv[0] == "/bin/sh":
        return argv[1]
    return argv[0] if argv else None


def _hooks(data: Json) -> Json:
    if not isinstance(data.get("hooks"), dict):
        data["hooks"] = {}
    return data["hooks"]


def _list(hooks: Any, native: str) -> list[Any]:
    v = hooks.get(native) if isinstance(hooks, dict) else None
    return v if isinstance(v, list) else []


def apply(adapter: Adapter, data: Json, command_for: Callable[[str], HookCommand], marker: str) -> None:
    """Replace this runtime's entries with fresh ones for every event the agent registers."""
    adapter.prepare(data)
    hooks = _hooks(data)
    for native, canonical in adapter.events:
        hooks[native] = [e for e in _list(hooks, native) if not is_ours(e, marker)] + [
            adapter.entry(canonical, command_for(canonical))
        ]


def remove(adapter: Adapter, data: Json, marker: str) -> None:
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for native, _ in adapter.events:
            if isinstance(hooks.get(native), list):
                hooks[native] = [e for e in hooks[native] if not is_ours(e, marker)]


def only_xtrom(adapter: Adapter, data: Json) -> bool:
    """True when a file we own holds nothing but empty hook lists (safe to delete)."""
    hooks = data.get("hooks")
    return (
        adapter.owns_file
        and set(data) <= {"version", "hooks"}
        and not (isinstance(hooks, dict) and any(hooks.values()))
    )


def installed(adapter: Adapter, data: Json, marker: str) -> bool:
    hooks = data.get("hooks") if isinstance(data, dict) else None
    return all(any(is_ours(e, marker) for e in _list(hooks, n)) for n, _ in adapter.events)


def our_scripts(adapter: Adapter, data: Json, marker: str) -> list[str | None]:
    hooks = data.get("hooks") if isinstance(data, dict) else None
    return [
        hook_script(argv)
        for n, _ in adapter.events
        for e in _list(hooks, n)
        if is_ours(e, marker)
        for argv in commands_in(e)
    ]
