"""Browser automation tools: what a browser action does, by risk.

Coding agents drive real browsers through MCP servers (Playwright, Puppeteer, Chrome DevTools,
Browserbase/Stagehand, Claude in Chrome) and through Anthropic's computer-use tool. Every page they
read can carry instructions for the model, so the hook treats a browser like any other untrusted
source and gates what the agent does with it. Most of a browsing session is harmless (snapshots,
scrolling, focusing fields); the consequence lives in a few moments: submitting a form, running
script in the page, uploading a file, touching the site's cookies or storage, or navigating to a URL
that could carry data out. This module only names those moments. The policy is in hook.py, and
hook.ts mirrors both (the differential test keeps them identical).

Kinds:
  observe      read the page (snapshot, screenshot, console, network list, tabs, wait). Not a sink.
  input        type or fill a field without submitting. Not a sink, but marks pending input.
  interact     click, hover, drag, select. Not a sink, unless input is pending (then it may submit).
  submit       an action that commits: submit flag, Enter, accepting a dialog, a click on an element
               described as Send/Pay/Delete/Sign in/...
  navigate     load a URL. Treated as an HTTP fetch, so secrets in the URL are egress.
  exec         run script in the page or browser (evaluate, run_code), or manage extensions/PWAs.
  upload       hand local files to the page.
  credentials  read or change cookies, localStorage, sessionStorage, storage state.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

KINDS = ("observe", "input", "interact", "submit", "navigate", "exec", "upload", "credentials")

# MCP servers whose tools drive a browser. Matched as a whole word in the server name.
_SERVER_RE = re.compile(
    r"(^|[_-])(playwright|puppeteer|browser|browsermcp|chrome|chromium|devtools|stagehand|browserbase"
    r"|hyperbrowser|steel|selenium|webdriver|browser_use)([_-]|$)",
    re.I,
)
# Tool-name prefixes that say "browser" even when the server is named something else.
_PREFIX_RE = re.compile(r"^(browserbase_stagehand|browserbase|browser|puppeteer|playwright|stagehand|chrome)_", re.I)

_OP_TABLE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("credentials", re.compile(r"(^|_)(cookies?|local_?storage|session_?storage|storage_state|indexed_?db)(_|$)")),
    (
        "exec",
        re.compile(
            r"^(evaluate(_script)?|run_code(_unsafe)?|javascript(_tool)?|execute(_\w+)?|run_script|eval"
            r"|(install|reload|uninstall)_extension|trigger_extension_action|(install|launch|uninstall)_pwa"
            r"|shortcuts_execute|route|unroute|network_state_set|set_extra_http_headers)$"
        ),
    ),
    ("upload", re.compile(r"^(file_upload|upload(_file|_image)?|drop|set_input_files)$")),
    ("navigate", re.compile(r"^(navigate(_page)?|goto|go_to|open_url|open_page|new_page|new_tab|tabs_create(_mcp)?)$")),
    ("dialog", re.compile(r"^handle_dialog$")),
    ("key", re.compile(r"^(press_key|press|key|keyboard_press)$")),
    ("input", re.compile(r"^(type(_text)?|fill(_form|_in)?|form_input|select_option|select|set_value)$")),
    ("interact", re.compile(r"^(click(_at)?|double_click|drag|hover|tap|act)$")),
    (
        "observe",
        re.compile(
            r"^(snapshot|take_snapshot|screenshot|take_screenshot|\w*console_messages?|\w*network_requests?"
            r"|tabs|tabs_context(_mcp)?|tabs_close(_mcp)?|list_pages|select_page|close(_page)?|resize(_page|_window)?|wait(_for)?"
            r"|find|read_page|get_page_text|get_text|extract|observe|navigate_back|navigate_forward|go_back"
            r"|go_forward|emulate(_media)?|pdf_save|get_config|lighthouse_audit|get_css_styles|performance_\w+"
            r"|\w*heapsnapshot\w*|screencast_\w+|list_\w+|get_\w+|install|session_create|session_close)$"
        ),
    ),
)

# The visible label of what the agent is about to click. Words that mean "this commits something".
_COMMIT_RE = re.compile(
    r"\b(submit|send|pay|payment|buy|purchase|order|checkout|check out|confirm|delete|remove|transfer|post"
    r"|publish|sign ?in|sign ?up|log ?in|authori[sz]e|allow|approve|accept|grant|save|subscribe|install"
    r"|merge|deploy|book|reserve|donate|withdraw|share|invite|reply|comment|upload|continue)\b",
    re.I,
)
_ENTER_RE = re.compile(r"(^|\+)(enter|return|kp_enter|numpadenter)$", re.I)

_COMPUTER_OBSERVE = frozenset(
    {"screenshot", "zoom", "cursor_position", "mouse_move", "scroll", "wait", "scroll_to", "find"}
)
_COMPUTER_INTERACT = frozenset(
    {
        "left_click",
        "right_click",
        "middle_click",
        "double_click",
        "triple_click",
        "left_click_drag",
        "left_mouse_down",
        "left_mouse_up",
        "hold_key",
    }
)
_TYPED_KEYS = ("text", "value", "values", "promptText", "prompt_text", "function", "code", "script")
_LABEL_KEYS = (
    "element",
    "startElement",
    "endElement",
    "description",
    "action",
    "instruction",
    "label",
    "name",
    "selector",
)


@dataclass(frozen=True)
class BrowserOp:
    kind: str
    url: str | None = None
    typed: tuple[str, ...] = field(default_factory=tuple)  # text the agent puts into the page
    files: tuple[str, ...] = field(default_factory=tuple)  # local paths handed to the page


def _words(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).replace("-", "_").lower()


def is_browser_tool(tool_name: str) -> bool:
    if tool_name == "computer":
        return True
    if not tool_name.startswith("mcp__"):
        return False
    parts = tool_name.split("__")
    server, tool = (parts[1], "__".join(parts[2:])) if len(parts) > 2 else ("", parts[-1])
    return bool(_SERVER_RE.search(server) or _PREFIX_RE.match(_words(tool)))


def _op_name(tool_name: str) -> str:
    tool = tool_name.split("__")[-1] if tool_name.startswith("mcp__") else tool_name
    return _PREFIX_RE.sub("", _words(tool), count=1)


def _strings(value: Any, keys: tuple[str, ...], depth: int = 0) -> list[str]:
    """String values under `keys`, including inside lists of field objects (fill_form)."""
    out: list[str] = []
    if depth > 4:
        return out
    if isinstance(value, dict):
        for k, v in value.items():
            if k in keys:
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, list):
                    out.extend(x for x in v if isinstance(x, str))
            if isinstance(v, (dict, list)):
                out.extend(_strings(v, keys, depth + 1))
    elif isinstance(value, list):
        for v in value:
            out.extend(_strings(v, keys, depth + 1))
    return out


def _files(tool_input: dict[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    for key in ("paths", "filePaths", "file_paths", "files", "path", "filePath", "file_path"):
        v = tool_input.get(key)
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            out.extend(x for x in v if isinstance(x, str))
    return tuple(out)


def _commit_label(tool_input: dict[str, Any]) -> bool:
    return any(_COMMIT_RE.search(s) for s in _strings(tool_input, _LABEL_KEYS))


def _computer(tool_input: dict[str, Any]) -> BrowserOp:
    action = str(tool_input.get("action") or "").lower()
    typed = tuple(_strings(tool_input, ("text",)))
    if action in _COMPUTER_OBSERVE:
        return BrowserOp("observe")
    if action in _COMPUTER_INTERACT:
        return BrowserOp("interact")
    if action == "type":
        return BrowserOp("input", typed=typed)
    if action == "key":
        return BrowserOp("submit" if _ENTER_RE.search(str(tool_input.get("text") or "").strip()) else "interact")
    # An action we don't know yet could be anything: treat it as a commit (fail closed).
    return BrowserOp("submit", typed=typed)


def classify(tool_name: str, tool_input: dict[str, Any]) -> BrowserOp | None:
    """The browser op for a tool call, or None when the tool isn't a browser tool or the op is
    unknown (the caller then falls back to its generic MCP rules)."""
    if not is_browser_tool(tool_name):
        return None
    op = _op_name(tool_name)
    if op == "computer":
        return _computer(tool_input)
    typed = tuple(_strings(tool_input, _TYPED_KEYS))
    for kind, rx in _OP_TABLE:
        if not rx.search(op):
            continue
        if kind == "navigate":
            url = tool_input.get("url") or tool_input.get("uri")
            return BrowserOp("navigate", url=str(url)) if url else BrowserOp("observe")
        if kind == "observe" and op == "tabs":
            act = str(tool_input.get("action") or "").lower()
            url = tool_input.get("url")
            return BrowserOp("navigate", url=str(url)) if act == "new" and url else BrowserOp("observe")
        if kind == "dialog":
            accept = tool_input.get("accept") is True or str(tool_input.get("action") or "").lower() == "accept"
            return BrowserOp("submit" if accept else "interact", typed=typed)
        if kind == "key":
            key = str(tool_input.get("key") or tool_input.get("text") or "").strip()
            return BrowserOp("submit" if _ENTER_RE.search(key) else "interact")
        if kind == "input":
            submit_key = str(tool_input.get("submitKey") or tool_input.get("submit_key") or "")
            if tool_input.get("submit") is True or _ENTER_RE.search(submit_key):
                return BrowserOp("submit", typed=typed)
            return BrowserOp("input", typed=typed)
        if kind == "interact":
            return BrowserOp("submit" if _commit_label(tool_input) else "interact", typed=typed)
        if kind == "upload":
            return BrowserOp("upload", typed=typed, files=_files(tool_input))
        return BrowserOp(kind, typed=typed)
    return None
