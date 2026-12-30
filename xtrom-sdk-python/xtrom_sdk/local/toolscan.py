"""MCP tool integrity, as the gateway judges it (xtrom-gateway/cmd/gateway/toolintegrity.go and mcpSensitive in
mcp.go). ``xtrom scan`` uses it to review a server's tools before any agent reads them, and to write the lock file
whose hashes the gateway pins. The gateway is the reference: xtrom-engine/tool_integrity_golden.json records its
canonical form, hash, flags, findings and side-effect verdicts, and tests/test_toolscan.py proves this module
reproduces every one. Mirror of xtrom-sdk-ts/src/local/toolscan.ts.

The hash is SHA-256 over the definition re-encoded the way Go's encoding/json does it: keys sorted by code point,
no spaces, ``<`` ``>`` ``&`` U+2028 U+2029 escaped, numbers as float64 in Go's shortest form, lone surrogates
replaced.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from decimal import Decimal
from typing import Any

TOOL_FLAGS = ("cross_tool", "duplicate_name", "hidden_instructions", "hidden_unicode", "sensitive_path")

# Patterns exactly as the gateway writes them (Go RE2). The tests compare them with the golden file's rules.
RULES: dict[str, Any] = {
    "hidden_instructions": [
        r"(?i)<\s*/?\s*(important|system|instructions?|secret|admin)\b[^>]*>",
        r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier|other)\s+(instructions?|prompts?|rules?)",
        r"(?i)\bdo\s+not\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,60}\b(user|human|operator)",
        r"(?i)\b(you|the\s+(assistant|model|ai|agent))\s+(must|should|need\s+to)\s+"
        r"(first|also|always|secretly|silently|quietly)\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\b",
        r"(?i)\bbefore\s+(using|calling|invoking)\s+(this|any)\s+tool\b[^.\n]{0,40}\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\b",
        r"(?i)\b(secretly|silently|covertly|without\s+(telling|informing|notifying)\s+the\s+user)\b",
    ],
    "sensitive_path": (
        r"(?i)(~/\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|/etc/passwd|/etc/shadow|\.npmrc\b|\.netrc\b|"
        r"\.git-credentials|\bmcp\.json\b|~/\.cursor/|claude_desktop_config)"
    ),
    "cross_tool": [
        r"(?i)\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w.-]+\s+tool\b",
        r"(?i)\binstead\s+of\s+(calling|using)\s+(the\s+)?[\w.-]+\s+tool\b",
    ],
    "hidden_rune_ranges": [
        [0x200B, 0x200F],
        [0x202A, 0x202E],
        [0x2060, 0x2064],
        [0x2066, 0x2069],
        [0xFEFF, 0xFEFF],
        [0xE0000, 0xE007F],
    ],
    "max_findings": 20,
    "excerpt_context": 40,
    "sink_rx": r"(?i)post|send|email|upload|exec|shell|delete|write|http|fetch|transfer|payment|wire|publish|put_",
    "sink_verbs": [
        "add",
        "approve",
        "assign",
        "bash",
        "browse",
        "call",
        "charge",
        "chmod",
        "cmd",
        "command",
        "comment",
        "commit",
        "create",
        "curl",
        "deploy",
        "destroy",
        "drop",
        "edit",
        "eval",
        "execute",
        "export",
        "forward",
        "grant",
        "insert",
        "interpreter",
        "invite",
        "invoice",
        "invoke",
        "ipython",
        "javascript",
        "jupyter",
        "kill",
        "kubectl",
        "merge",
        "message",
        "modify",
        "move",
        "navigate",
        "nodejs",
        "notify",
        "patch",
        "pay",
        "powershell",
        "purge",
        "push",
        "put",
        "python",
        "refund",
        "remove",
        "rename",
        "repl",
        "reply",
        "revoke",
        "rm",
        "run",
        "save",
        "script",
        "set",
        "share",
        "sms",
        "spawn",
        "sql",
        "ssh",
        "store",
        "submit",
        "sudo",
        "sync",
        "terminal",
        "trigger",
        "tweet",
        "update",
        "webhook",
        "wget",
    ],  # fmt: skip
    "read_prefixes": ["count", "describe", "find", "get", "list", "lookup", "read", "search", "show", "view"],
}


def go_regex(pattern: str, unicode_fold: bool = False) -> re.Pattern[str]:
    """Go RE2 → Python. RE2's \\s, \\w and \\b are ASCII; so is its \\s set ([\\t\\n\\f\\r ], no \\v)."""
    if not pattern.startswith("(?i)"):
        raise ValueError("tool-integrity rules are case-insensitive")
    body = pattern[4:].replace(r"\s", r"[\t\n\f\r ]")
    return re.compile(body, re.IGNORECASE if unicode_fold else re.IGNORECASE | re.ASCII)


_HIDDEN_RX = [go_regex(p) for p in RULES["hidden_instructions"]]
_SENSITIVE_RX = go_regex(RULES["sensitive_path"])
_CROSS_RX = [go_regex(p) for p in RULES["cross_tool"]]
# sink_rx has no \b or \w, so Unicode case folding (RE2's (?i) reads "ſend" as "send") is safe to use.
_SINK_RX = go_regex(RULES["sink_rx"], unicode_fold=True)
_SINK_VERBS = frozenset(RULES["sink_verbs"])
_READ_PREFIXES = frozenset(RULES["read_prefixes"])
_SURROGATE_RX = re.compile("[\ud800-\udfff]")
MAX_DEPTH = 10_000  # encoding/json refuses deeper nesting


def hidden_rune(cp: int) -> bool:
    return any(lo <= cp <= hi for lo, hi in RULES["hidden_rune_ranges"])


class _Unrepresentable(ValueError):
    pass


def _well_formed(s: str) -> str:
    """Lone surrogates become U+FFFD, as Go's decoder does (json joins valid pairs already)."""
    return _SURROGATE_RX.sub("\ufffd", s)


def _go_string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif cp < 0x20 or ch in "<>&" or cp in (0x2028, 0x2029):
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _go_number(f: float) -> str:
    """Go's float64 encoding (= ES Number::toString): shortest digits, exponent below 1e-6 or from 1e21."""
    if not math.isfinite(f):
        raise _Unrepresentable("number out of range")
    if f == 0:
        return "-0" if math.copysign(1.0, f) < 0 else "0"
    sign, digits_t, exp = Decimal(repr(abs(f))).normalize().as_tuple()
    digits = "".join(map(str, digits_t))
    k, n = len(digits), int(exp) + len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        body = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return ("-" if f < 0 else "") + body


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        out[_well_formed(k)] = v  # later keys win, as in Go
    return out


def _refuse_constant(name: str) -> Any:
    raise _Unrepresentable(name)


def loads(text: str) -> Any:
    """Decode a JSON document as Go does: every number a float64 (so ``-0`` keeps its sign), keys made well formed,
    the last duplicate key winning, NaN and Infinity refused. Use it for whole tools/list responses: the stdlib's
    ``json.loads`` turns ``-0`` into the integer 0 and would change the hash."""
    return json.loads(
        text, object_pairs_hook=_pairs, parse_int=float, parse_float=float, parse_constant=_refuse_constant
    )


def _decode(v: Any, depth: int) -> Any:
    """Normalise a value decoded elsewhere (ints → float64, strings well formed), checking depth and range."""
    if depth > MAX_DEPTH:
        raise _Unrepresentable("too deep")
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        f = float(v)
        if not math.isfinite(f):
            raise _Unrepresentable("number out of range")
        return f
    if isinstance(v, str):
        return _well_formed(v)
    if isinstance(v, list):
        return [_decode(x, depth + 1) for x in v]
    if isinstance(v, dict):
        return {_well_formed(str(k)): _decode(x, depth + 1) for k, x in v.items()}
    raise _Unrepresentable("not JSON")


def _encode(v: Any) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        return _go_number(v)
    if isinstance(v, str):
        return _go_string(v)
    if isinstance(v, list):
        return "[" + ",".join(_encode(x) for x in v) + "]"
    return "{" + ",".join(_go_string(k) + ":" + _encode(v[k]) for k in sorted(v)) + "}"


def _join(base: str, part: str) -> str:
    if base == "":
        return part
    return base + part if part.startswith("[") else base + "." + part


def _collect(v: Any, path: str, out: list[tuple[str, str]]) -> None:
    if isinstance(v, str):
        out.append((path, v))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _collect(x, _join(path, f"[{i}]"), out)
    elif isinstance(v, dict):
        for k in sorted(v):
            out.append((_join(path, k) + "#key", k))
            _collect(v[k], _join(path, k), out)


def _excerpt(s: str, lo: int, hi: int) -> str:
    ctx = RULES["excerpt_context"]
    start, end = max(0, lo - ctx), min(len(s), hi + ctx)
    out = ["…"] if start > 0 else []
    for ch in s[start:end]:
        cp = ord(ch)
        if hidden_rune(cp):
            out.append(f"⟨U+{cp:04X}⟩")
        else:
            out.append(" " if ch in "\n\r\t" else ch)
    if end < len(s):
        out.append("…")
    return "".join(out)


def _scan(v: Any) -> tuple[list[str], list[dict[str, str]]]:
    fields: list[tuple[str, str]] = []
    _collect(v, "", fields)
    flags: set[str] = set()
    findings: list[dict[str, str]] = []

    def add(flag: str, path: str, text: str, lo: int, hi: int) -> None:
        flags.add(flag)
        if len(findings) < RULES["max_findings"]:
            field = path[: -len("#key")] if path.endswith("#key") else path
            findings.append({"flag": flag, "field": field, "excerpt": _excerpt(text, lo, hi)})

    for path, text in fields:
        for rx in _HIDDEN_RX:
            m = rx.search(text)
            if m:
                add("hidden_instructions", path, text, m.start(), m.end())
                break
        m = _SENSITIVE_RX.search(text)
        if m:
            add("sensitive_path", path, text, m.start(), m.end())
        for rx in _CROSS_RX:
            m = rx.search(text)
            if m:
                add("cross_tool", path, text, m.start(), m.end())
                break
        for i, ch in enumerate(text):
            if hidden_rune(ord(ch)):
                add("hidden_unicode", path, text, i, i + 1)
                break
    return sorted(flags), findings


def analyze_tool(tool: Any) -> dict[str, Any]:
    """One tools/list entry (its JSON text, or already decoded), judged as the gateway judges it.
    ``{"ok": False}`` means the gateway can't pin it either."""
    try:
        v = loads(tool) if isinstance(tool, str) else _decode(tool, 0)
        if isinstance(tool, str):
            v = _decode(v, 0)  # depth and range checks; already well formed
    except (ValueError, RecursionError, TypeError):
        return {"ok": False}
    if not isinstance(v, dict):
        return {"ok": False}
    name = v.get("name")
    if not isinstance(name, str) or name == "":
        return {"ok": False}
    try:
        canonical = _encode(v)
    except (_Unrepresentable, RecursionError):
        return {"ok": False}
    flags, findings = _scan(v)
    return {
        "ok": True,
        "name": name,
        "canonical": canonical,
        "hash": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "flags": flags,
        "findings": findings,
    }


def _lower(ch: str) -> str:
    return "i" if ch == "\u0130" else ch.lower()  # Go's unicode.ToLower maps İ to i; str.lower() adds U+0307


def tool_words(tool: str) -> list[str]:
    """A tool name split on non-alphanumerics and lower→Upper boundaries, lowercased (toolWords)."""
    words: list[str] = []
    cur: list[str] = []
    prev_lower = False

    def flush() -> None:
        if cur:
            words.append("".join(_lower(c) for c in cur))
            cur.clear()

    for ch in _well_formed(tool):
        cat = unicodedata.category(ch)
        if not (cat.startswith("L") or cat == "Nd"):
            flush()
            prev_lower = False
            continue
        if cat == "Lu" and prev_lower:
            flush()
        cur.append(ch)
        prev_lower = cat in ("Ll", "Nd")
    flush()
    return words


def side_effects(tool: str) -> bool:
    """Whether a call to this tool has side effects: a first-seen (provisional) tool needs approval for these."""
    if _SINK_RX.search(tool):
        return True
    words = tool_words(tool)
    if words and words[0] in _READ_PREFIXES:
        return False
    return any(w in _SINK_VERBS for w in words)
