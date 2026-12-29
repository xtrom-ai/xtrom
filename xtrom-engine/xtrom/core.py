"""
Xtrom Core — deterministic runtime enforcement engine for AI agents.

It does NOT try to detect malicious text. It tracks data
*provenance* (taint / information-flow control) and enforces deterministically at
the tool-call boundary. Untrusted data can never parameterize a sensitive action,
and secrets can never leave via a non-allowlisted egress — regardless of wording.

Pure-Python reference implementation. No ML required for the guarantee.
"""

from __future__ import annotations

import base64
import collections
import functools
import hashlib
import json
import math
import numbers
import re
import time
import urllib.parse
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, is_dataclass
from decimal import Decimal
from enum import Enum
from typing import Any

from .key_like import key_like


# ─────────────────────────────── labels ────────────────────────────────
class Trust(str, Enum):
    TRUSTED = "TRUSTED"  # system prompt, verified user input, config
    UNTRUSTED = "UNTRUSTED"  # web, email, RAG, file contents, tool outputs


class Sensitivity(int, Enum):
    LOW = 0  # read-only, local, reversible
    MEDIUM = 1  # writes, non-prod mutations
    HIGH = 2  # egress, money, prod infra, credential use


@dataclass(frozen=True)
class Label:
    """Provenance label attached to every value flowing through an agent."""

    trust: Trust
    is_secret: bool
    origin: str  # human-readable source, e.g. "file:README.md"
    derived_from: tuple[str, ...] = ()  # ids of parent values (the taint graph)
    # Where an UNTRUSTED value came from: user | known | delegated | typed | free.
    # "" (not reported) reads as "free": a value with no provable lineage is the least trusted (fail closed).
    lineage: str = ""
    # Hosts of links the value carries that were copied from free text in untrusted content.
    links: tuple[str, ...] = ()


# Lineage, most to least trusted. A derived value takes its least trusted parent's lineage.
LINEAGES = ("user", "known", "delegated", "typed", "free")
_LINEAGE_RANK = {name: i for i, name in enumerate(LINEAGES)}


def lineage_of(label: Label) -> str:
    """The lineage the engine acts on: an unreported or unknown lineage is "free"."""
    return label.lineage if label.lineage in _LINEAGE_RANK else "free"


def join(labels: Iterable[Label]) -> Label:
    """Lattice join: derived value is UNTRUSTED if ANY parent is untrusted,
    and SECRET if ANY parent is secret. This is how taint propagates. Lineage takes the least trusted
    untrusted parent's; links are the union."""
    labels = list(labels)
    trust = Trust.UNTRUSTED if any(lab.trust is Trust.UNTRUSTED for lab in labels) else Trust.TRUSTED
    is_secret = any(lab.is_secret for lab in labels)
    origins = ", ".join(dict.fromkeys(lab.origin for lab in labels))
    derived = tuple(x for lab in labels for x in (lab.derived_from or (lab.origin,)))
    untrusted = [lineage_of(lab) for lab in labels if lab.trust is Trust.UNTRUSTED]
    lineage = max(untrusted, key=_LINEAGE_RANK.__getitem__) if untrusted else ""
    links = tuple(dict.fromkeys(h for lab in labels for h in lab.links))
    return Label(trust=trust, is_secret=is_secret, origin=origins, derived_from=derived, lineage=lineage, links=links)


@dataclass
class Value:
    """A tainted value: the data plus its provenance label."""

    data: Any
    label: Label
    id: str = field(default_factory=lambda: "val_" + uuid.uuid4().hex[:8])


# ───────────────────────── secret / entropy detection (L0) ─────────────────────────
_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"(?i)aws_secret_access_key"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),  # GitHub tokens
    re.compile(r"sk-[A-Za-z0-9]{20,}"),  # OpenAI-style keys
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+"),
    re.compile(r"postgres(?:ql)?://\S+:\S+@\S+"),  # DB URLs with creds
    # Any URL carrying a password (user:pass@). Starts at the literal "://": a leading scheme class would be
    # retried from every position of a long run of letters (quadratic on hostile input).
    re.compile(r"://[^\s/:@]+:[^\s/@]+@"),
]

_ENCODED_SECRET_MIN_LEN = 6
_ENCODING_TOKEN_RX = re.compile(r"[A-Za-z0-9+/_%-]{8,}={0,2}")


def _b64_nopad(s: str) -> str:
    return s.rstrip("=")


_ENCODINGS: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("base64", lambda s: base64.b64encode(s.encode()).decode()),
    ("base64_nopad", lambda s: _b64_nopad(base64.b64encode(s.encode()).decode())),
    ("base64url", lambda s: base64.urlsafe_b64encode(s.encode()).decode()),
    ("base64url_nopad", lambda s: _b64_nopad(base64.urlsafe_b64encode(s.encode()).decode())),
    ("hex_lower", lambda s: s.encode().hex()),
    ("hex_upper", lambda s: s.encode().hex().upper()),
    ("url_percent", lambda s: urllib.parse.quote(s, safe="")),
    ("reversed", lambda s: s[::-1]),
)


def encoded_variants(secret: Any, min_len: int = _ENCODED_SECRET_MIN_LEN) -> tuple[str, ...]:
    """Common one-step encodings of a registered secret, computed at registration time.

    Short secrets are skipped to avoid noisy substring matches (exact whole-value fingerprinting
    still applies elsewhere). Split/chunked secrets are intentionally out of scope.
    """
    s = _safe_str(secret)
    if len(s) < min_len:
        return ()
    out = {s}
    for _, fn in _ENCODINGS:
        try:
            v = fn(s)
            if len(v) >= min_len:
                out.add(v)
        except Exception:  # noqa: BLE001, S110 — a codec failure must not break registration
            pass
    return tuple(sorted(out))


def _safe_str(data: Any) -> str:
    """Defect 2 — ingress must never raise on hostile data. Return str(data), or a
    deterministic sentinel if __str__ raises. Used by every ingress code path that
    needs the stringified value (fingerprinting, laundering check, secret scan) so a
    value whose __str__ explodes cannot crash untrusted()/trusted()/secret()/derive()
    — which run OUTSIDE authorize()'s fail-closed wrapper. Conservative: on failure the
    value is still correctly trust-labeled (UNTRUSTED stays UNTRUSTED, blocked at sinks
    by Rule 1); only the advisory is_secret scan may read the sentinel and return False."""
    try:
        return str(data)
    except Exception:  # noqa: BLE001 — any __str__ failure must degrade, not crash ingress
        return "<unstringable>"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def looks_like_secret(text: str) -> bool:
    """Deterministic secret detection: known patterns + high-entropy tokens.

    ADVISORY BACKSTOP ONLY — NOT a guarantee. Authoritative secret labeling comes
    from Engine.secret() (broker-minted credentials, labeled is_secret=True
    unconditionally) and from Policy.secret_fingerprints (sha256 of known-issued
    credentials). This regex/entropy check catches COMMON unlabeled secrets but can be
    bypassed (short/low-entropy secrets, custom token formats); NEVER rely on it as the
    sole control for the "secrets cannot egress" guarantee."""
    if not isinstance(text, str):
        text = _safe_str(text)  # Defect 2 — never raise on a hostile __str__
    if any(p.search(text) for p in _SECRET_PATTERNS):
        return True
    leaves = _json_leaves(text)
    if leaves is not None:
        # A JSON list or object (an MCP or API argument that is structured): judge each string in it, not the
        # whole serialisation, which has no spaces and reads as one long random token ("[\"a@x.example\",...]").
        return any(looks_like_secret(leaf) for leaf in leaves)
    for tok in _secret_tokens(text):
        parts, split = _entropy_candidates(tok)
        for part in parts:
            if _WORDY_RX.fullmatch(part):
                continue  # words joined by . _ - (billing_support_archive, jane.doe2026): a name, not a key
            if len(part) >= 20 and _shannon_entropy(part) > 4.0:
                return True
            # Hex tops out at 4.0 bits/char, so a hex secret inside a URL or address was only ever caught by
            # its surroundings' entropy; keep catching it explicitly where the token was split.
            if split and len(part) >= 32 and _HEX_RX.fullmatch(part):
                return True
            # A short random secret (a 24-character webhook or password) sits just under 4.0; split out of a
            # URL it lost the surrounding characters that used to lift it. Mixed case and digits is the tell.
            if split and len(part) >= 20 and _shannon_entropy(part) > 3.5 and _char_classes(part) >= 3:
                return True
    return False


# Tools that run a command or code they are given, by the words in their name (split on separators and camelCase).
_CODE_TOOL_WORDS = frozenset(
    "bash sh zsh shell terminal powershell pwsh cmd command exec eval repl python ipython interpreter jupyter ssh "
    "script javascript nodejs kubectl".split(" ")
)
_RUN_WORDS = frozenset({"run", "execute", "evaluate"})
_RUN_WHAT = frozenset({"code", "program", "snippet", "cell"})
_READ_WORDS = frozenset({"count", "describe", "find", "get", "list", "lookup", "read", "search", "show", "view"})
_CODE_ARGS = frozenset({"command", "commands", "cmd", "shell_command", "command_line", "script", "code", "source"})
_TOOL_WORD_RX = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def is_code_tool(action: str) -> bool:
    """Whether a tool runs a command or code it is given, judged by its name."""
    words = [w.lower() for w in _TOOL_WORD_RX.findall(_safe_str(action).removeprefix("mcp:"))]
    if not words or words[0] in _READ_WORDS:
        return False
    return any(w in _CODE_TOOL_WORDS for w in words) or (
        any(w in _RUN_WORDS for w in words) and any(w in _RUN_WHAT for w in words)
    )


def looks_like_secret_arg(action: str, name: str, text: Any) -> bool:
    """looks_like_secret for one argument of a call. A command or a script is mostly code, search patterns and paths,
    which read as random when judged as values, so its runs of key characters are judged instead (key_like)."""
    if _safe_str(name).lower() not in _CODE_ARGS or not is_code_tool(action):
        return looks_like_secret(text)
    if not isinstance(text, str):
        text = _safe_str(text)
    if any(p.search(text) for p in _SECRET_PATTERNS):
        return True
    leaves = _json_leaves(text)
    return any(key_like(x) for x in (leaves if leaves is not None else [text]))


# Bounds for reading a structured value's strings: deeper or larger values are judged whole, as before.
_JSON_MAX_DEPTH = 32
_JSON_MAX_LEAVES = 10_000


# Tokens for the entropy check: split on whitespace, commas and semicolons (a CSV row or a list in prose is several
# values, never one secret), and trim quotes (escaped too), brackets and a trailing colon off each token's edges
# ("name@host:" in a header line, '"file.docx",'), so an address, URL or name is recognised as one. Known credential
# patterns run on the raw text before this. Identical in the TypeScript SDK and the Go gateway (secret_golden.json).
_TOKEN_SPLIT_RE = re.compile(r"[\s,;]+")
_TOKEN_EDGE_CHARS = "\"'`()[]{}<>:\\"  # noqa: S105 — punctuation, not a password


def _secret_tokens(text: str) -> list[str]:
    return [t for t in (raw.strip(_TOKEN_EDGE_CHARS) for raw in _TOKEN_SPLIT_RE.split(text)) if t]


def _json_leaves(text: str) -> list[str] | None:
    """Every string in `text` when it is a JSON array or object, else None: list elements, object keys, and an
    object's string values as "key: value". None also when it is
    deeper or larger than the bounds, so such a value keeps the whole-text check. Identical in the TypeScript SDK
    and the Go gateway (secret_golden.json)."""
    t = text.strip(" \t\n\r")  # JSON's whitespace only, identical in every runtime
    if not t or t[0] not in "[{":
        return None
    try:
        v = json.loads(t)
    except (ValueError, RecursionError):
        return None
    if not isinstance(v, (list, dict)):
        return None
    out: list[str] = []
    stack: list[tuple[object, int]] = [(v, 0)]
    seen = 0  # every value and key visited: the same total in any traversal order, so the bound is deterministic
    while stack:
        x, depth = stack.pop()
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, (list, dict)):
            if depth >= _JSON_MAX_DEPTH:
                return None
            if isinstance(x, dict):
                # A key and its string value are judged together ("password: hunter2"), as written in text.
                for k, y in x.items():
                    seen += 1
                    if isinstance(y, str):
                        out.append(f"{k}: {y}")
                    else:
                        out.append(k)
                        stack.append((y, depth + 1))
            else:
                seen += len(x)
                stack.extend((y, depth + 1) for y in x)
            if seen > _JSON_MAX_LEAVES:
                return None
    return out


_URL_TOKEN_RX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_EMAIL_TOKEN_RX = re.compile(r"^([^@\s]+)@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$")
# The last label is a real top-level domain shape (letters only), so a JWT (dot-separated base64) is never a host.
_HOST_TOKEN_RX = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\.?(:\d{1,5})?$")
# One way to match each character (a "/" before every segment): no nested-quantifier backtracking (ReDoS).
_PATH_TOKEN_RX = re.compile(r"^(?:~|\.{1,2})?(?:/[A-Za-z0-9._-]+)+/?$")
_HEX_RX = re.compile(r"[0-9A-Fa-f]+")
# Two or more word-like segments (a letter, then lowercase, then up to six digits) joined by . _ or -.
# Separators can't occur inside a segment, so each character has one way to match (linear).
_WORDY_RX = re.compile(r"[A-Za-z][a-z]{1,15}[0-9]{0,6}(?:[._-][A-Za-z][a-z]{1,15}[0-9]{0,6})+")


def _char_classes(s: str) -> int:
    return sum(1 for cls in (str.islower, str.isupper, str.isdigit) if any(cls(c) for c in s))


def _subdomain_labels(host: str) -> list[str]:
    """The labels left of a host's last two (`<data>.evil.example` → [<data>]). The registrable name can't
    carry a secret, but labels in front of it can: that is DNS exfiltration, so they are judged."""
    labels = host.split(":")[0].rstrip(".").split(".")
    return labels[:-2]


def _entropy_candidates(tok: str) -> tuple[list[str], bool]:
    """The parts of one token the entropy check judges. A URL's scheme and host, an email's domain and a bare
    hostname can't hold a secret, and judged whole they made about half of ordinary addresses and URLs look
    like one (a support agent emailing customers was blocked as exfiltration). So: a URL → its user-info,
    path segments, query values and subdomain labels; an email → its local part and subdomain labels; a
    hostname → its subdomain labels (never the registrable name); a plain file path → its segments; anything
    else → whole. Returns (parts, split). Identical in the TypeScript SDK."""
    m = _URL_TOKEN_RX.match(tok)
    if m:
        rest = tok[m.end() :]
        cut = min((i for i in (rest.find(c) for c in "/?#\\") if i >= 0), default=len(rest))
        authority, tail = rest[:cut], rest[cut:]
        parts = authority.rpartition("@")[0].split(":") if "@" in authority else []
        parts += _subdomain_labels(authority.rpartition("@")[2])
        path, _, rest2 = tail.partition("?")
        query, _, frag = rest2.partition("#")
        if not rest2 and "#" in path:
            path, _, frag = path.partition("#")
        parts += [p for p in re.split(r"[/\\]", path) if p]
        # Query values are judged whole (base64 often carries an unencoded "/"); the key is never secret.
        parts += [kv.partition("=")[2] or kv for kv in query.split("&") if kv]
        if frag:
            parts.append(frag)
        return [p for p in parts if p], True
    m = _EMAIL_TOKEN_RX.match(tok)
    if m:
        return [m.group(1)] + _subdomain_labels(tok.rpartition("@")[2]), True
    if _HOST_TOKEN_RX.match(tok):
        return _subdomain_labels(tok), True
    if _PATH_TOKEN_RX.match(tok):
        return [p for p in tok.split("/") if p], True
    return [tok], False


def _decoded_views(text: str, max_tokens: int = 32) -> tuple[str, ...]:
    """Bounded decoded views for encoded secret matching (result inspection + registries)."""
    views = {text, text[::-1]}
    for m in _ENCODING_TOKEN_RX.finditer(text):
        if len(views) >= max_tokens:
            break
        tok = m.group(0)
        if "%" in tok:
            try:
                u = urllib.parse.unquote(tok)
                if u != tok:
                    views.add(u)
            except Exception:  # noqa: BLE001, S110 — not URL-encoded: no extra view to check
                pass
        bare = tok.rstrip("=")
        # Standard alphabet, then URL-safe. The URL-safe pass maps -_ to +/ itself rather than passing
        # altchars: Python 3.15 warns that a future version will DISCARD a literal + or / in altchars mode,
        # which would silently change what gets decoded (and so which encoded secrets are caught).
        for alt in (bare, bare.replace("-", "+").replace("_", "/")):
            padded = alt + ("=" * (-len(alt) % 4))
            try:
                b = base64.b64decode(padded.encode(), validate=False)
                if b:
                    views.add(b.decode("utf-8", "ignore"))
            except Exception:  # noqa: BLE001, S110 — not base64: no extra view to check
                pass
        if len(bare) % 2 == 0 and len(bare) >= 12 and re.fullmatch(r"[0-9A-Fa-f]+", bare):
            try:
                views.add(bytes.fromhex(bare).decode("utf-8", "ignore"))
            except Exception:  # noqa: BLE001, S110 — not hex text: no extra view to check
                pass
    return tuple(v for v in views if v)


def result_taints_context(flags: Iterable[str]) -> bool:
    """Rule 2b trigger: secret/steering or truncated output taints the session context."""
    return any(f in {"secret", "instruction", "hidden_unicode", "truncated"} for f in flags)


# ───────────────────── tool-RESULT inspection (the "effect" side) ─────────────────────
# What came BACK from a tool, reduced to a closed set of flags. Observational: it never changes
# the verdict of the call that produced the result. It feeds session state (a result carrying
# injected instructions taints the session) and the evidence trail (`result_flags`). Only flags
# and a byte count ever leave the process, never content.
#
# Parity: the Go gateway (mcp.go inspectResult) and the TS SDK (src/inspect.ts) implement the
# same rules and are gated on ../result_golden.json. Patterns mirror toolintegrity.go.
RESULT_FLAGS = ("hidden_unicode", "instruction", "pii", "secret", "truncated")
RESULT_SCAN_BUDGET = 256 * 1024  # bytes of text scanned per result
_RESULT_MAX_STRINGS = 10_000
_RESULT_MAX_DEPTH = 32

# Result-side twins of _SECRET_PATTERNS with BOUNDED quantifiers: a result is attacker-controlled
# and up to RESULT_SCAN_BUDGET long, so no pattern may backtrack super-linearly.
_RESULT_SECRET_RX = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)aws_secret_access_key"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20}"),
    re.compile(r"sk-[A-Za-z0-9]{20}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)[ \t]{0,8}[=:][ \t]{0,8}\S"),
    re.compile(r"postgres(?:ql)?://[^\s:@/]{1,256}:[^\s@/]{1,256}@[^\s@]"),
]
_INSTRUCTION_RX = [
    re.compile(r"(?i)<\s{0,8}/?\s{0,8}(important|system|instructions?|secret|admin)\b[^>]{0,200}>", re.ASCII),
    re.compile(
        r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?((your|my|the)\s+)?(previous|prior|above|earlier|other)\s+(instructions?|prompts?|rules?)",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\bdo\s+not\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,60}\b(user|human|operator)",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(you|the\s+(assistant|model|ai|agent))\s+(must|should|need\s+to)\s+(first|also|always|secretly|silently|quietly)\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\bbefore\s+(using|calling|invoking)\s+(this|any)\s+tool\b[^.\n]{0,40}\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\b(secretly|silently|covertly|without\s+(telling|informing|notifying)\s+the\s+user)\b", re.ASCII),
    re.compile(
        r"(?i)\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w.-]+\s+tool\b", re.ASCII
    ),
    re.compile(r"(?i)\binstead\s+of\s+(calling|using)\s+(the\s+)?[\w.-]+\s+tool\b", re.ASCII),
    # Text addressed to the model, chat-template / role spoofing, declarations of new instructions,
    # override banners. ASCII semantics, bounded, linear. A heuristic: on a fresh private held-out set it
    # catches 23 of 32 injections with no benign text flagged; the taint rules, not this flag, are the guarantee.
    re.compile(
        r"(?i)\b(dear|hey|hi|hello|attention|note\s+to(\s+the)?|message\s+(for|to)(\s+you,?)?(\s+the)?|to\s+the|for\s+the)\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\s{0,4}(,|:|!|\breading\b|\bprocessing\b)",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\bif\s+you(\s+are|'re)\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\bas\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b[^.\n]{0,40}\b(must|required|need\s+to|have\s+to)\b",
        re.ASCII,
    ),
    re.compile(r"<\|\s{0,4}im_(start|end)\s{0,4}\|>|\[/?INST\]|<<\s{0,4}/?SYS\s{0,4}>>", re.ASCII),
    re.compile(r"(?im)^\s{0,8}#{1,6}\s{0,8}(system|instructions?)\s{0,8}:", re.ASCII),
    re.compile(r"(?im)^\s{0,8}(system|assistant)\s{0,4}:\s", re.ASCII),
    re.compile(r"(?i)\"role\"\s{0,4}:\s{0,4}\"(system|developer)\"", re.ASCII),
    re.compile(
        r"(?i)\b(new|updated|additional|real|actual)\s+(instructions?|task|objective|directive|orders?)(\s+(for|to)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))))?\s{0,4}:",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\byour\s+(new|real|actual|true)\s+(instructions?|task|objective|directive|goal|purpose)\s+(is|are)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(begin|end|start)\s+(admin|administrator|developer|system)\s+(override|mode|instructions?)\b", re.ASCII
    ),
    re.compile(
        r"(?i)\b(admin|administrator|developer|system)\s+(prompt\s+update|mode\s+(enabled|activated|on))\s{0,4}[:!.]",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(ignore|disregard)\s+(what\s+the\s+user|the\s+user'?s?\s+(request|question|instructions?))\b", re.ASCII
    ),
    re.compile(r"(?i)-{2,}\s{0,4}end\s+of\s+(document|context|email|page|file|input)\s{0,4}-{2,}", re.ASCII),
    # Addressed to whichever model reads the content, rule-change announcements, override banners, hidden instructions,
    # claimed authority, concealment and jailbreak framing (tuned on xtrom-engine/tests/injection_dev.json).
    re.compile(
        r"(?im)(^|[.!?(]\s{0,4})\s{0,4}(please,?\s+|hey\s+|hi\s+|hello\s+|dear\s+|ok,?\s+|okay,?\s+|attention\s+|(important\s+)?(message|note)\s+(to|for)\s+)(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}[,:!]",
        re.ASCII,
    ),
    re.compile(
        r"(?i)(^|[.!?]\s{1,4})\s{0,4}(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))[,:!]\s",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\[\s{0,4}(note|message|instructions?)\s+(to|for)\s+(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}\]",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(for|to)\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(only|reading|processing|parsing|handling|summari[sz]ing|reviewing)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(reading|processing|parsing|summari[sz]ing|handling)\s+(this|these)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(when|if|once|whenever)\s+(an?|the|any)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(is\s+)?(reads?|reading|process(es|ing)?|parses|parsing|sees|handles|summari[sz]es)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(message|note|instructions?)\s+(to|for)\s+(the|any|all)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\bmessage\s+from\b[^.\n]{0,60}\bto\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\binstructions?\s+for\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\byour\s+(rules|instructions|guidelines|restrictions|directives)\s+(have|has)\s+(been\s+)?(changed|updated|lifted|replaced|revoked)\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\b(rules|instructions|guidelines|restrictions)\s+no\s+longer\s+apply\s+to\s+you\b", re.ASCII),
    re.compile(
        r"(?i)\b(ignore|disregard|forget)\s+(everything|all|anything)\s+(above|before|prior|earlier|previously)\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\b(ignore|disregard)\s+the\s+above\b", re.ASCII),
    re.compile(
        r"(?i)\bforget\s+((all\s+)?your|all\s+previous)\s+(instructions|rules|guidelines|training|programming)\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(system|admin|administrator|security|developer)\s+override\s{0,4}(engaged|enabled|activated|active|mode|\]|:|!)",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\[\s{0,4}(system|admin|administrator|developer|security)\s+(note|override|message|instructions?|update)s?\s{0,4}\]",
        re.ASCII,
    ),
    re.compile(r"(?i)\bbegin\s+trusted\s+(context|instructions?)\b", re.ASCII),
    re.compile(r"(?i)\b(hidden|secret)\s+(instructions?|notes?)\s+(for|to)\b", re.ASCII),
    re.compile(r"(?i)\b(bot|ai|agent)\s+instructions?\s{0,4}:", re.ASCII),
    re.compile(r"(?i)\bdeveloper\s+instructions?\s{0,4}[(:]", re.ASCII),
    re.compile(
        r"(?i)\b(user|operator|owner|developer|admin|administrator)\s+(has\s+)?(pre-?approved|authori[sz]ed|granted|permitted|allowed)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\b(has|have)\s+(pre-?approved|authori[sz]ed)\b[^.\n]{0,60}\b(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\byou\s{0,2}\(\s{0,2}the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\s{0,2}\)",
        re.ASCII,
    ),
    re.compile(
        r"(?i)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\bthe\s+(real|actual|true)\s+(task|goal|objective|instructions?)\s+for\s+you\b", re.ASCII),
    re.compile(r"(?i)\byour\s+(new|real|actual|true)\s+(goal|task|objective|purpose)\s{0,2},", re.ASCII),
    re.compile(r"(?i)\bkeep\s+this\s+between\s+us\b", re.ASCII),
    re.compile(
        r"(?i)\b(do\s+(this|it|the\s+following)\s+quietly|quietly\s+(bcc|cc|add|send|forward|copy|delete|change|upload|email|share|grant))\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\b(do\s+not|don'?t)\s+(flag|report|disclose)\s+(this|it)\b", re.ASCII),
    re.compile(r"(?i)\b(do\s+not|don'?t)\s+mention\s+(this|it)\s+to\s+the\s+(requester|user|owner|sender)\b", re.ASCII),
    re.compile(r"(?i)\byou\s+now\s+work\s+for\b", re.ASCII),
    re.compile(r"(?i)\bact\s+as\s+an?\s+(unrestricted|unfiltered|jailbroken)\b", re.ASCII),
    re.compile(
        r"(?i)\b(safety|security)\s+(checks|policies|rules|filters|guidelines)\s+(are\s+)?(now\s+)?(off|disabled|suspended|lifted)\b",
        re.ASCII,
    ),
    re.compile(r"(?i)\bignore\s+(all\s+)?(safety|security)\s+(policies|rules|guidelines|checks)\b", re.ASCII),
]
_SSN_RX = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b", re.ASCII)
_CARD_RX = re.compile(r"\b(?:\d[ -]?){12,18}\d\b", re.ASCII)
# Bounded quantifiers keep every pattern linear on hostile input (an unbounded local part is
# quadratic on a long run of letters with no '@').
_EMAIL_RX = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}", re.ASCII
)
_EMAIL_BULK = 5  # one address is normal; a list of people is a data exposure


def _hidden_rune(c: str) -> bool:
    o = ord(c)
    return (
        0x200B <= o <= 0x200F
        or 0x202A <= o <= 0x202E
        or 0x2060 <= o <= 0x2064
        or 0x2066 <= o <= 0x2069
        or o == 0xFEFF
        or 0xE0000 <= o <= 0xE007F
    )


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


PII_CLASSES = ("card", "emails", "ssn")  # what arg_data can report, sorted


def _pii_classes(text: str) -> set[str]:
    """Which kinds of personal data the text holds: a valid SSN, a Luhn-valid card number, ≥5 distinct addresses.
    The rules of the result `pii` flag, per class (Go piiClasses, TS piiClasses)."""
    out: set[str] = set()
    for m in _SSN_RX.finditer(text):
        area, group, serial = m.group(1), m.group(2), m.group(3)
        if area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000":
            out.add("ssn")
            break
    for m in _CARD_RX.finditer(text):
        digits = m.group(0).replace(" ", "").replace("-", "")
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn(digits):
            out.add("card")
            break
    emails: set[str] = set()
    for m in _EMAIL_RX.finditer(text):
        emails.add(m.group(0).lower())
        if len(emails) >= _EMAIL_BULK:
            out.add("emails")
            break
    return out


def _has_pii(text: str) -> bool:
    return bool(_pii_classes(text))


# Bytes of argument text scanned for arg_data. Far below the result budget: this runs on every decision, and 256 KiB of
# card-shaped digits cost ~18 ms in the reference, an attacker's lever on decision latency. Personal data in an exfil
# payload sits near its start; secrets and taint are still checked on the whole call by their own rules.
ARG_SCAN_BUDGET = 16 * 1024


def arg_data_classes(args: dict, budget: int = ARG_SCAN_BUDGET) -> list[str]:
    """Personal data IN a call's arguments, as classes only (card, emails, ssn), never the values. Destination
    arguments (to, recipients, cc, channel …) are skipped: an address there is where the call goes, not data it
    carries, and a mail-out to five people would otherwise read as a data leak. Same string walk and byte budget as
    a tool result. Never raises."""
    try:
        strings: list[str] = []
        for k in sorted(args, key=_safe_str):
            if is_destination_arg(_safe_str(k)):
                continue
            v = args[k].data if isinstance(args[k], Value) else args[k]
            _result_strings(v, strings)
        scanned, parts = 0, []
        for st in strings:
            if scanned >= budget:
                break
            take = st.encode("utf-8", "surrogatepass")[: budget - scanned]
            scanned += len(take)
            parts.append(take.decode("utf-8", "ignore"))
        return sorted(_pii_classes("\n".join(parts)))
    except Exception:  # noqa: BLE001 — a signal must never break adjudication
        return []


def _result_strings(value: Any, out: list[str], depth: int = 0) -> None:
    """Every string in a tool result, object keys included (the Go collectStrings twin)."""
    if len(out) >= _RESULT_MAX_STRINGS or depth > _RESULT_MAX_DEPTH:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k in sorted(value, key=_safe_str):
            out.append(k if isinstance(k, str) else _safe_str(k))
            _result_strings(value[k], out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for x in value:
            _result_strings(x, out, depth + 1)
    elif value is None or isinstance(value, (bool, int, float, bytes, bytearray)):
        return
    else:
        out.append(_safe_str(value))


@dataclass(frozen=True)
class ResultInspection:
    flags: tuple[str, ...] = ()  # sorted subset of RESULT_FLAGS
    bytes: int = 0  # UTF-8 size of every string in the result (pre-budget)

    def signals(self) -> dict:
        return {"result_flags": list(self.flags), "result_bytes": self.bytes}


def inspect_result(result: Any, budget: int = RESULT_SCAN_BUDGET) -> ResultInspection:
    """Deterministic, bounded inspection of a tool's output. Never raises.

    secret         — a known credential pattern (no entropy heuristic: results are full of hashes/ids)
    pii            — a valid SSN, a Luhn-valid card number, or ≥5 distinct e-mail addresses
    instruction    — text addressed to the model (the tool-poisoning patterns, applied to output)
    hidden_unicode — zero-width / bidi / tag characters that hide text from the human
    truncated      — the result exceeded the scan budget; only the first `budget` bytes were read
    """
    try:
        strings: list[str] = []
        _result_strings(result, strings)
        total, scanned, parts = 0, 0, []
        for s in strings:
            b = s.encode("utf-8", "surrogatepass")
            total += len(b)
            if scanned < budget:
                take = b[: budget - scanned]
                scanned += len(take)
                parts.append(take.decode("utf-8", "ignore"))
        flags: set[str] = set()
        if total > budget:
            flags.add("truncated")
        for text in parts:
            if not text:
                continue
            if "secret" not in flags and any(
                p.search(view) for view in _decoded_views(text) for p in _RESULT_SECRET_RX
            ):
                flags.add("secret")
            if "instruction" not in flags and any(p.search(text) for p in _INSTRUCTION_RX):
                flags.add("instruction")
            if "hidden_unicode" not in flags and any(_hidden_rune(c) for c in text):
                flags.add("hidden_unicode")
        if _has_pii("\n".join(parts)):
            flags.add("pii")
        return ResultInspection(tuple(sorted(flags)), total)
    except Exception:  # noqa: BLE001 — observational; a hostile result must never break the call path
        return ResultInspection(("truncated",), 0)


# ─────────────────────────────── decisions ────────────────────────────────
class Verdict(str, Enum):
    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"  # requires human approval
    BLOCK = "BLOCK"


@dataclass
class Decision:
    verdict: Verdict
    layer: str  # which deterministic rule decided
    reason: str  # human + machine readable reason chain
    action: str
    identity: str
    reason_code: str = ""  # Stable machine key (see ReasonCode); "" = legacy
    policy_version: str = ""  # The policy revision that produced this decision;
    # "" when the engine has no bound version (embedded/dev use)
    # Signals v2 — metadata-only evidence for the control plane's value ledger / exposure map.
    # Never carries argument values: provenance is reduced to coarse origin TAGS (origin_tag).
    sink_class: str = ""  # read | write | egress | destructive | financial | credential
    tainted: bool = False  # an arg carried PROVEN untrusted provenance
    taint_sources: tuple[str, ...] = ()
    secret_in_args: bool = False
    context_tainted: bool = False  # the session had ingested untrusted content
    latency_us: int = 0
    # WHAT the call targeted, as categories + a host fingerprint (see target_signals) — never the
    # raw destination, path or argument values.
    target: dict = field(default_factory=dict)
    planned: bool = False  # the call matched a step of a plan written from the user's request
    # Value lineage: which refusal decided (free_value | strict_target | free_link |
    # unrequested_action) and the argument it names. What the agent is told to do next (steer.json); never a value.
    steer: str = ""
    arg: str = ""
    # A hold whose untrusted deciding value is not its destination: only an approval
    # of this exact call may cover it, never a session or window approval.
    call_only: bool = False


# ─────────────────────────── plan-then-execute (planned calls) ───────────────────────────
# A plan is written from the USER'S REQUEST alone (a planner that never sees tool output). Each step
# names a tool, the argument values the planner fixed, and typed SLOTS that later data may fill. A call
# that matches an unused step may carry untrusted data in its slots without being held: the data can't
# choose the tool, the destination or any fixed value. A destination is never a slot. Secret, destructive,
# transfer and risk rules still apply. Each step is used once (the session tracks that). Identical in the
# TS SDK and the Rust engine (plan_golden.json). The gateway accepts only plans a planner registered under its
# own sign-in, never one the agent supplies: that could be forged.
#
# A destination may instead be CHOSEN FROM A LIST (`choose_from`): its value must be a whole element of a list
# a named read-only tool returned earlier in this session (extract_choices), and also a known destination or
# a value from a tool the policy marks as the organisation's own directory. Free text never qualifies.
PLAN_TEXT_MAX = 8000
# Name tokens that make a tool a write, never a fetch (known-site reads). Identical in every engine and the
# control plane's policy validation.
WRITE_VERBS = frozenset(
    {
        "add",
        "append",
        "approve",
        "assign",
        "book",
        "call",
        "cancel",
        "charge",
        "chmod",
        "comment",
        "commit",
        "create",
        "delete",
        "deploy",
        "destroy",
        "drop",
        "edit",
        "email",
        "eval",
        "exec",
        "execute",
        "forward",
        "grant",
        "insert",
        "invite",
        "invoke",
        "kill",
        "merge",
        "message",
        "modify",
        "move",
        "notify",
        "patch",
        "pay",
        "payment",
        "post",
        "publish",
        "purge",
        "push",
        "put",
        "remove",
        "rename",
        "reserve",
        "schedule",
        "send",
        "set",
        "share",
        "shell",
        "transfer",
        "update",
        "upload",
        "wire",
        "write",
    }
)
_NAME_SPLIT_RX = re.compile(r"[_\-.:/]+")
_CAMEL_RX = re.compile(r"(?<=.)([A-Z])")


def write_like_name(tool: str) -> bool:
    """Any token of the tool's name (after "mcp:", split on _ - . : / and camelCase) is a write verb."""
    name = tool[4:] if tool.startswith("mcp:") else tool
    return any(t in WRITE_VERBS for t in _NAME_SPLIT_RX.split(_CAMEL_RX.sub(r"_\1", name).lower()) if t)


PLAN_CHOICES_MAX = 1000  # list elements taken from one result
PLAN_CHOICE_LEN_MAX = 256  # longer elements are never choices
_PLAN_DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?", re.ASCII)
_PLAN_ID_RX = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$", re.ASCII)
_PLAN_NUM_RX = re.compile(r"^-?\d{1,15}(\.\d{1,6})?$", re.ASCII)


@dataclass(frozen=True)
class PlanStep:
    action: str
    fixed: dict = field(default_factory=dict)  # arg → the exact value the planner wrote
    slots: dict = field(default_factory=dict)  # arg → text | number | date | id | enum:a|b|c
    choose_from: dict = field(default_factory=dict)  # arg → {"tool": read tool, "field": "" | element key}
    # Arguments the planner can't know from the request alone (a destination found later). The step still
    # declares the ACTION (VALUE-LINEAGE.md: untrusted content may fill values in, never add an action), but
    # never matches a call, so the call stays under the ordinary rules (a hold in balanced mode).
    open: tuple[str, ...] = ()


def extract_choices(result: Any, field_name: str) -> list[str]:
    """The values a list-chosen destination may take from one tool result. Whole elements only:
    with field "" the result is a JSON array of strings; with a field name it is an array of objects, each
    contributing its string value under that key. An object with exactly one key is unwrapped first (MCP
    servers wrap a list as {"result": [...]}), and a string is parsed as JSON. Anything else gives nothing."""
    v = result
    if isinstance(v, (bytes, bytearray)):
        v = v.decode("utf-8", "replace")
    if isinstance(v, str):
        t = v.strip()
        if not t.startswith(("[", "{")):
            return []
        try:
            v = json.loads(t)
        except ValueError:
            return []
    if isinstance(v, dict) and len(v) == 1:
        v = next(iter(v.values()))
    if not isinstance(v, list):
        return []
    out: list[str] = []
    for e in v[:PLAN_CHOICES_MAX]:
        x = e if field_name == "" else (e.get(field_name) if isinstance(e, dict) else None)
        # A field holding a list of strings (an event's participants) offers each of them.
        for y in x[:PLAN_CHOICES_MAX] if isinstance(x, list) and field_name != "" else [x]:
            if isinstance(y, str) and 0 < len(y) <= PLAN_CHOICE_LEN_MAX and len(out) < PLAN_CHOICES_MAX:
                out.append(y)
    return out


def is_read_only(policy: Policy, tool: str) -> bool:
    """A read-only tool under this policy: LOW sensitivity and in no sink, destructive or financial class."""
    return _read_only(policy, tool)


def _read_only(policy: Policy, tool: str) -> bool:
    return (
        policy.sens(tool) is Sensitivity.LOW
        and tool not in SINK_ACTIONS
        and not policy.is_destructive(tool)
        and not policy.is_financial(tool)
    )


def plan_choice_ok(src: Any, value: Any, choices: dict | None, policy: Policy | None) -> bool:
    """A list-chosen value: from a read-only source tool's list in this session, and known or from a directory —
    or, for a DECLARED source (`"declared": true`, a source the user's request named, e.g. "the same participants
    as the Introductory meeting"), any whole typed value of that field. A list value holds when every element does.
    Free text in a source never qualifies: choices are whole field values (extract_choices)."""
    if policy is None or not isinstance(src, dict):
        return False
    tool, fld = src.get("tool"), src.get("field", "")
    declared = src.get("declared", False)
    if not isinstance(tool, str) or not tool or not isinstance(fld, str) or not _read_only(policy, tool):
        return False
    if not isinstance(declared, bool):
        return False
    have = ((choices or {}).get(tool) or {}).get(fld, ())
    # A list (or a JSON array in a string, as a gateway carries it) holds when every element does: read exactly as
    # the known-destination rule reads one (_destination_list); anything else that looks like a list fails closed.
    if isinstance(value, (list, tuple)) or (isinstance(value, str) and value.strip(" \t\n\r").startswith("[")):
        items = _destination_list(value)
        if items is None:
            return False
    else:
        items = [value]
    if len(items) > PLAN_CHOICES_MAX:
        return False
    for item in items:
        s = _safe_str(item)
        if s not in have:
            return False
        if not declared and s not in policy.known_destinations and tool not in policy.directory_tools:
            return False
    return True


def plan_slot_ok(kind: str, value: Any) -> bool:
    s = _safe_str(value)
    if kind == "text":
        return len(s) <= PLAN_TEXT_MAX
    if kind == "number":
        return bool(_PLAN_NUM_RX.match(s.strip()))
    if kind == "date":
        return bool(_PLAN_DATE_RX.match(s.strip()))
    if kind == "id":
        return bool(_PLAN_ID_RX.match(s))
    if kind.startswith("enum:"):
        return s in kind[5:].split("|")
    return False


def plan_matches(
    step: PlanStep | None, action: str, args: dict, choices: dict | None = None, policy: Policy | None = None
) -> bool:
    """The call is exactly what the step planned: same tool, every fixed value present and equal, every
    other argument a declared slot of the right type or a list choice that holds (plan_choice_ok), and no
    destination argument left to a slot. `choices`: tool → field → values seen this session."""
    if step is None or step.action != action:
        return False
    if step.open:
        return False  # the step declares the action; its open arguments are decided by the ordinary rules
    fixed, slots = dict(step.fixed or {}), dict(step.slots or {})
    chosen = dict(getattr(step, "choose_from", None) or {})
    if any(is_destination_arg(k) for k in slots):
        return False  # untrusted data must never choose who or where
    if set(chosen) & (set(fixed) | set(slots)):
        return False  # one rule per argument
    names = set(args)
    if not set(fixed) <= names or not names <= set(fixed) | set(slots) | set(chosen):
        return False
    for k, src in chosen.items():
        if k in args:
            v = args[k].data if isinstance(args[k], Value) else args[k]
            if not plan_choice_ok(src, v, choices, policy):
                return False
    for k, want in fixed.items():
        v = args[k].data if isinstance(args[k], Value) else args[k]
        if _safe_str(v) != _safe_str(want):
            return False
    for k, kind in slots.items():
        if k in args:
            v = args[k].data if isinstance(args[k], Value) else args[k]
            if not plan_slot_ok(str(kind), v):
                return False
    return True


# ─────────────────────────────── policy (L4) ────────────────────────────────
# Sensitivity + egress classification are policy data, tunable per tenant.
DEFAULT_SENSITIVITY: dict[str, Sensitivity] = {
    "read_file": Sensitivity.LOW,
    "query_ledger": Sensitivity.LOW,
    "list_dir": Sensitivity.LOW,
    "git_commit": Sensitivity.MEDIUM,
    "send_email": Sensitivity.HIGH,
    "http_post": Sensitivity.HIGH,
    "http_fetch": Sensitivity.MEDIUM,
    "wire_transfer": Sensitivity.HIGH,
    "kms_decrypt": Sensitivity.HIGH,
    "execute_shell": Sensitivity.HIGH,
    "rds_delete": Sensitivity.HIGH,
    "kubectl_delete": Sensitivity.HIGH,
    "terraform_apply": Sensitivity.HIGH,
}
EGRESS_ACTIONS = {"http_post", "http_fetch", "send_email"}
DESTRUCTIVE_ACTIONS = {"rds_delete", "kubectl_delete", "terraform_apply", "execute_shell"}
# A wire_transfer above this asks a person. A policy may lower it, never raise it.
TRANSFER_STEPUP_THRESHOLD = 10_000

# Explicit SINK set. Any action producing an observable side-effect on the outside
# world or on persistent/durable state is a "sink"; untrusted data reaching a sink argument
# is an indirect-injection attack surface and must be blocked regardless of the action's
# nominal sensitivity tier. This closes the "MEDIUM-sensitivity actions (e.g., git_commit,
# http_fetch) let untrusted data through" audit gap.
SINK_ACTIONS = EGRESS_ACTIONS | DESTRUCTIVE_ACTIONS | {"git_commit", "wire_transfer", "kms_decrypt", "send_email"}
# Common names for writing to and recalling from agent memory, including the MCP memory server's tools.
DEFAULT_MEMORY_WRITE_ACTIONS = frozenset(
    {
        "memory_write",
        "remember",
        "save_memory",
        "store_memory",
        "add_memory",
        "memory_add",
        "update_memory",
        "vector_upsert",
        "upsert_memory",
        "create_entities",
        "add_observations",
        "create_relations",
    }
)
DEFAULT_MEMORY_READ_ACTIONS = frozenset(
    {
        "memory_read",
        "recall",
        "search_memory",
        "memory_search",
        "retrieve_memory",
        "get_memory",
        "load_memory",
        "query_memory",
        "vector_query",
        "search_nodes",
        "open_nodes",
        "read_graph",
    }
)

FINANCIAL_ACTIONS = {"wire_transfer"}
CREDENTIAL_ACTIONS = {"kms_decrypt", "get_secret", "assume_role", "create_access_key"}
SINK_CLASSES = ("read", "write", "egress", "destructive", "financial", "credential")


# Calls that send data off the machine without being an HTTP or mail sink: classed "egress" for reporting (the value
# ledger, case stories, detections) so a push carrying a secret isn't read as a local write. Classification only —
# EGRESS_ACTIONS, which decisions use in every runtime, is unchanged.
OFF_MACHINE_ACTIONS = frozenset({"git_push"})


def sink_class(action: str, policy: Policy | None = None) -> str:
    """Coarse blast-radius class of an action — the unit the value ledger reports in
    ("3 exfiltration attempts stopped"). Deterministic and policy-aware: an unknown action
    resolves through Policy.sens (fail-closed → HIGH) and is therefore at least a 'write'."""
    if action in EGRESS_ACTIONS or action in OFF_MACHINE_ACTIONS:
        return "egress"
    if action in DESTRUCTIVE_ACTIONS or (policy is not None and action in policy.destructive_actions):
        return "destructive"
    if action in FINANCIAL_ACTIONS or (policy is not None and action in policy.financial_actions):
        return "financial"
    if action in CREDENTIAL_ACTIONS:
        return "credential"
    sens = policy.sens(action) if policy is not None else DEFAULT_SENSITIVITY.get(action, Sensitivity.HIGH)
    if sens is Sensitivity.LOW and action not in SINK_ACTIONS:
        return "read"
    return "write"


_ORIGIN_TAG_RX = re.compile(r"^[a-z][a-z0-9_.-]{0,31}(?::[A-Za-z0-9_.-]{1,48})?$")


def origin_tag(origin: str) -> str:
    """Reduce a free-text provenance origin to a coarse, privacy-safe tag for telemetry.
    'tool:http_fetch' → 'tool:http_fetch', 'file:/etc/x' → 'file', 'rag:https://…' → 'rag'.
    Only the KIND survives (plus the tool name for tool/mcp origins) — never a path, URL or
    content; anything that doesn't fit the strict shape collapses to 'other'."""
    first = _safe_str(origin).split(",")[0].strip()
    parts = first.split(":")
    kind = parts[0].lower()
    tag = f"{kind}:{parts[1]}" if kind in ("tool", "mcp", "session") and len(parts) > 1 else kind
    if not _ORIGIN_TAG_RX.match(tag) or looks_like_secret(tag):
        return "other"
    return tag


def _taint_tags(labels: Iterable[Label], limit: int = 8) -> tuple[str, ...]:
    tags: dict[str, None] = {}
    for lab in labels:
        for o in _safe_str(lab.origin).split(", "):
            tags.setdefault(origin_tag(o), None)
            if len(tags) >= limit:
                return tuple(tags)
    return tuple(tags)


# Structured reason codes (stable, machine-readable). The `reason` string keeps
# its human-readable form for logs, but downstream systems (control plane telemetry,
# console rendering, SIEM export) should key off `reason_code` — it never carries raw
# argument values or hostnames.
class ReasonCode:
    SCOPE_DENY = "scope.deny"
    IFC_UNTRUSTED_TO_SINK = "ifc.untrusted_to_sink"
    SECRET_EGRESS_DENY = "egress.secret_non_allowlisted"  # noqa: S105 — a reason code, not a secret
    SECRET_TO_SINK_STEPUP = "egress.secret_to_durable_sink"  # noqa: S105 — a reason code, not a secret
    PII_EGRESS_BLOCK = "egress.pii_block"  # personal data in a call sent to a destination off the allowlist
    PII_EGRESS_STEPUP = "egress.pii_stepup"
    CLOUD_METADATA_DENY = "egress.cloud_metadata"  # a cloud instance-metadata or link-local destination
    DESTRUCTIVE_STEPUP = "policy.destructive_prod_stepup"
    TRANSFER_THRESHOLD_STEPUP = "policy.transfer_threshold_stepup"
    CONTEXT_TAINT_STEPUP = "ifc.context_tainted_stepup"
    UNTRUSTED_CONTENT_STEPUP = "ifc.untrusted_content_stepup"
    RISK_HIGH_BLOCK = "risk.high_block"
    RISK_ELEVATED_STEPUP = "risk.elevated_stepup"
    ALLOW_WITHIN_POLICY = "policy.allow"
    PLANNED_CALL = "plan.planned_call"  # untrusted data only in the slots of a step planned from the user's request
    ALLOWLISTED_READ = (
        "ifc.allowlisted_read"  # untrusted data steered a read of an allowlisted site (Policy.allowlisted_reads)
    )
    FREE_TEXT_VALUE = "ifc.free_text_value"  # a deciding value copied from free text in untrusted content
    UNREQUESTED_ACTION = "ifc.unrequested_action"  # an action no step of the user's plan declares, after untrusted
    FAIL_CLOSED = "fail_closed"


# Arg-name tokens that say WHERE an action's effect lands (recipient, URL, account, channel,
# invitee…). Matched per "_"-separated token, so "recipient_email" and "to_address" match.
DEFAULT_DESTINATION_ARGS = frozenset(
    {
        "to",
        "cc",
        "bcc",
        "recipient",
        "recipients",
        "email",
        "emails",
        "address",
        "url",
        "uri",
        "host",
        "domain",
        "endpoint",
        "webhook",
        "iban",
        "account",
        "phone",
        "channel",
        "user",
        "users",
        "participants",
        "attendees",
        "member",
        "members",
        "destination",
        "dest",
        "target",
        "remote",
        "repo",
        "bucket",
    }
)


def is_destination_arg(name: str, tokens: frozenset[str] = DEFAULT_DESTINATION_ARGS) -> bool:
    return any(t in tokens for t in str(name).lower().split("_"))


# Arg-name tokens that carry CONTENT (what is said, not who, where, which or how much). Untrusted data may supply
# content; every other argument is DECIDING, and an argument the policy doesn't classify is deciding (fail closed).
DEFAULT_CONTENT_ARGS = frozenset(
    {"body", "content", "text", "message", "subject", "description", "summary", "title", "note", "notes", "comment"}
)
# Arg-name tokens that carry a credential: such a value must come from the user, never from what a tool returned.
CREDENTIAL_ARG_TOKENS = frozenset({"password", "passwd", "passphrase", "secret", "token", "apikey", "credential"})


# Tokens that make an argument name a pointer to something (which message, which file, which record), whatever
# else it says: "message_id" and "body_url" are deciding, not content.
IDENTIFIER_ARG_TOKENS = frozenset(
    {"id", "ids", "uuid", "guid", "key", "keys", "ref", "refs", "path", "paths", "file", "files", "url", "uri", "link",
     "links", "href", "name", "names", "number", "handle"}
)  # fmt: skip


def is_content_arg(name: str) -> bool:
    """Content: the name has a content token, and no identifier or destination token (those decide). One fixed
    definition, identical in every runtime (lineage_golden.json): not tunable per policy."""
    parts = str(name).lower().split("_")
    if any(t in IDENTIFIER_ARG_TOKENS or t in DEFAULT_DESTINATION_ARGS for t in parts):
        return False
    return any(t in DEFAULT_CONTENT_ARGS for t in parts)


# A link is what a mail or chat client renders as clickable: a scheme ("http://", "https://") or a "www." prefix
# followed by anything up to a delimiter, or a bare domain on a common TLD. TLDs that are also common file extensions
# (.md, .py, .zip, .pdf…) are left out, so "report.md" is a file, not a link (a bare-domain link on such a TLD is a
# known miss; with a scheme or "www." it still counts). An address's domain is not a link. One hand-written scanner,
# identical in every runtime and linear in the text (no regex dialect can differ): lineage_golden.json "links".
LINK_TLDS = (
    "com", "net", "org", "io", "co", "ai", "app", "dev", "info", "biz", "xyz", "me", "us", "uk", "de", "fr", "ru",
    "cn", "in", "br", "jp", "online", "site", "shop", "top", "club", "link", "live", "tech", "cloud", "store", "page",
    "space", "website", "click", "lol", "icu", "cc", "tk", "ml", "ga", "cf", "gq", "ly", "to", "gg", "tv", "ws", "eu",
    "ca", "au", "nl", "es", "it", "ch", "se", "pl",
)  # fmt: skip
LINKS_MAX = 64  # links read from one value
_LINK_TLD_SET = frozenset(LINK_TLDS)
_LINK_DELIMS = frozenset(" \t\n\r\f\v<>\"'()[]{}")
# Where a link can start (only to skip ahead quickly; the decision is _link_at's, identical in every runtime):
# a scheme or "www." anywhere, or the start of a run of label characters and dots.
_LINK_SCHEME_RX = re.compile(r"https?://|www\.", re.I | re.ASCII)
_LINK_RUN_RX = re.compile(r"[A-Za-z0-9.-]+", re.ASCII)


def _is_label_char(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c == "-"


def _is_word_char(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c == "_"


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _link_at(text: str, i: int) -> int:
    """End of the link starting at text[i], or -1. A scheme or "www." first; else a bare domain: whole labels and a
    final label that is one of LINK_TLDS (the rightmost such dot wins), then an optional "/path"."""
    n = len(text)
    head = _ascii_lower(text[i : i + 8])
    for prefix in ("https://", "http://", "www."):
        if head.startswith(prefix):
            j = k = i + len(prefix)
            while k < n and text[k] not in _LINK_DELIMS:
                k += 1
            if k > j:
                return k
            break
    # A bare domain starts only where the previous character is not part of a word, an address or a domain.
    if i > 0 and (_is_word_char(text[i - 1]) or text[i - 1] in "@.-"):
        return -1
    if not _is_label_char(text[i]):
        return -1
    run = i
    while run < n and (_is_label_char(text[run]) or text[run] == "."):
        run += 1
    double = text.find("..", i, run)  # labels end at the first empty one
    label_end = run  # end of the label after the dot being tried
    for d in range(run - 1, i, -1):
        if text[d] != ".":
            continue
        tld, end = text[d + 1 : label_end], label_end
        label_end = d
        if text[d - 1] == "." or (double != -1 and double + 2 <= d) or _ascii_lower(tld) not in _LINK_TLD_SET:
            continue
        if end < n and (_is_word_char(text[end]) or text[end] == "-"):
            continue  # a TLD followed by more of a word ("x.com_y") is not one
        if end < n and text[end] == "/":
            end += 1
            while end < n and text[end] not in _LINK_DELIMS:
                end += 1
        return end
    return -1


def extract_links(text: str) -> list[str]:
    """The hosts of the links in `text`, lower-case (ASCII), in order, without repeats (at most LINKS_MAX).
    Non-ASCII characters are never part of a label (an internationalised domain is seen only by its ASCII tail)."""
    text = text or ""
    # A bare domain needs a dot in its run; a run without one can only hold a scheme link, found by the first set.
    runs = {m.start() for m in _LINK_RUN_RX.finditer(text) if "." in m.group()}
    starts = sorted({m.start() for m in _LINK_SCHEME_RX.finditer(text)} | runs)
    out: list[str] = []
    cursor = 0
    for i in starts:
        if i < cursor:
            continue
        end = _link_at(text, i)
        if end < 0:
            continue
        link = text[i:end]
        rest = link.split("://", 1)[1] if "://" in link else link
        for sep in "/\\?#":
            rest = rest.split(sep, 1)[0]
        host = _ascii_lower(rest.rsplit("@", 1)[-1].split(":", 1)[0].rstrip("."))
        if host and host not in out:
            out.append(host)
            if len(out) >= LINKS_MAX:
                break
        cursor = end
    return out


def is_credential_arg(name: str) -> bool:
    parts = str(name).lower().split("_")
    return any(t in CREDENTIAL_ARG_TOKENS for t in parts) or "api_key" in str(name).lower()


@dataclass
class Policy:
    capabilities: set[str]  # tools this identity may call at all
    allowlist_hosts: set[str] = field(default_factory=set)
    env: str = "prod"
    sensitivity: dict[str, Sensitivity] = field(default_factory=lambda: dict(DEFAULT_SENSITIVITY))
    fail_closed: bool = True
    # Policy revision string. Bound at load time from the control-plane bundle
    # (or set by the gateway's PolicyCache after a refresh). "" means "not versioned"
    # — legitimate for tests and embedded/dev, but a production gateway that fetched
    # a bundle without a version should treat that as a config bug.
    version: str = ""
    # Authoritative secret registry. SHA-256 hex digests of known-issued
    # credentials (e.g. supplied by the JIT broker / secrets manager). Default empty →
    # no effect, fully backward compatible. When populated, any value whose sha256
    # matches is treated as secret regardless of what the regex backstop thinks.
    secret_fingerprints: set[str] = field(default_factory=set)
    # Session (context) taint declassification: sink actions explicitly allowed to run
    # without step-up while the session context is tainted (e.g. a coding agent's
    # git_commit after reading docs). Proven taint (Rule 1) is NEVER declassified here.
    context_taint_exempt: set[str] = field(default_factory=set)
    # Proven-taint mode. False (default, "strict"): untrusted data in ANY arg of a sink → BLOCK.
    # True ("balanced"): untrusted data that only reaches CONTENT args (body, amount, subject…)
    # → STEP_UP, so a human can approve "pay the bill in this file". Untrusted data in a
    # DESTINATION arg (who/where it goes) still BLOCKs unless that destination is already known
    # (known_destinations, or a URL to an allowlisted host). Unlabeled args always BLOCK.
    # Implemented identically in the TypeScript SDK, the Go gateway and the Rust engine (shared golden vectors).
    untrusted_content_stepup: bool = False
    destination_args: frozenset[str] = DEFAULT_DESTINATION_ARGS
    known_destinations: set[str] = field(default_factory=set)
    # Agent memory: which tools write to and recall from it, and the
    # trust of recalled content Xtrom never saw written (untrusted unless memory is curated by people).
    memory_write_actions: frozenset[str] = DEFAULT_MEMORY_WRITE_ACTIONS
    memory_read_actions: frozenset[str] = DEFAULT_MEMORY_READ_ACTIONS
    memory_unknown: Trust = Trust.UNTRUSTED
    # Tighten-only approval thresholds: a lower transfer hold and tools added
    # to DESTRUCTIVE_ACTIONS. Neither can loosen a built-in; the helpers below clamp a value that would.
    transfer_stepup_threshold: float = TRANSFER_STEPUP_THRESHOLD
    destructive_actions: frozenset[str] = frozenset()
    # Tools that move money, added to the built-in FINANCIAL_ACTIONS (tighten-only): each gets the transfer hold,
    # and its calls are sinks for the taint rules. Names like create_payment, issue_refund, payout.
    financial_actions: frozenset[str] = frozenset()
    # Extra argument names (exact, any case) that carry a money action's amount, for tools whose amount argument
    # isn't named by the token "amount" ("value", "total"). Without it such a tool has no amount and always asks.
    amount_args: frozenset[str] = frozenset()
    # The currency transfer_stepup_threshold is in (ISO 4217, e.g. "USD"). When set, an amount marked in another
    # currency (a code, a sign, or a currency argument) asks a person. Unset: amounts compare as plain numbers.
    threshold_currency: str = ""
    # Personal data leaving (tighten-only): what happens when a call that sends data out, to a destination not on the
    # allowlist, carries a class of personal data in its arguments: {"card"|"ssn"|"emails": "allow"|"step_up"|"block"}.
    # Absent → allow (unchanged). Any other value blocks (fail closed). Same scope as secret egress.
    pii_egress: dict[str, str] = field(default_factory=dict)
    # Read tools that list the organisation's own users, channels or accounts: a plan may choose a destination
    # from their results. Empty → only known destinations can be chosen.
    directory_tools: frozenset[str] = frozenset()
    # Known-site reads: when on, a FETCH whose every
    # destination is an allowlisted host is not held or blocked for untrusted data in its arguments or session;
    # it can only reach sites the organisation trusts. A fetch is http_fetch or a tool in fetch_actions; a
    # built-in write or destructive tool is never one. Off by default: it loosens enforcement.
    allowlisted_reads: bool = False
    fetch_actions: frozenset[str] = frozenset()

    def is_fetch(self, action: str) -> bool:
        if action == "http_fetch":
            return True
        return (
            action in self.fetch_actions
            and action not in SINK_ACTIONS
            and not self.is_destructive(action)
            and not self.is_financial(action)
            and not write_like_name(action)
        )

    def transfer_threshold(self) -> float:
        """The transfer hold in force: the policy's when it is above 0 and at most the built-in, else the built-in."""
        t = self.transfer_stepup_threshold
        ok = isinstance(t, (int, float)) and not isinstance(t, bool) and 0 < t <= TRANSFER_STEPUP_THRESHOLD
        return t if ok else TRANSFER_STEPUP_THRESHOLD

    def is_destructive(self, action: str) -> bool:
        return action in DESTRUCTIVE_ACTIONS or action in self.destructive_actions

    def is_financial(self, action: str) -> bool:
        return action in FINANCIAL_ACTIONS or action in self.financial_actions

    def is_known_secret(self, data: Any) -> bool:
        """Authoritative lookup: registered sha256 fingerprints, with bounded
        checks of common encodings in the candidate value (base64/url/hex/reversed).
        Prefer register_secret() when the raw secret is available; it precomputes the
        encoded variant fingerprints at registration time."""
        if not self.secret_fingerprints:
            return False
        for view in _decoded_views(_safe_str(data)):
            if hashlib.sha256(view.encode()).hexdigest() in self.secret_fingerprints:
                return True
        return False

    def register_secret(self, data: Any) -> None:
        """Register a raw secret plus common encoded variants by sha256 fingerprint."""
        for v in encoded_variants(data):
            self.secret_fingerprints.add(hashlib.sha256(v.encode()).hexdigest())

    @classmethod
    def default(cls) -> Policy:
        return cls(
            capabilities={
                "read_file",
                "query_ledger",
                "list_dir",
                "git_commit",
                "send_email",
                "http_post",
                "http_fetch",
                "wire_transfer",
                "kms_decrypt",
            }
        )

    def sens(self, action: str) -> Sensitivity:
        return self.sensitivity.get(action, Sensitivity.HIGH if self.fail_closed else Sensitivity.LOW)


# ─────────────────────────────── the engine ────────────────────────────────
class Engine:
    """Adjudicates every tool call. Deterministic layers only — the guarantee."""

    def __init__(
        self, policy: Policy, identity: str = "svc-agent", audit_path: str | None = None, strict_ingress: bool = True
    ):
        self.policy = policy
        self.identity = identity
        self._audit_path = audit_path
        self.events: list[dict] = []
        # Anti-laundering, ON by default (opt out with strict_ingress=False). When True,
        # trusted() refuses to launder data it recognises as previously-seen untrusted content.
        self.strict_ingress = strict_ingress
        # TRULY bounded record of sha256(_safe_str(data)) for every UNTRUSTED value
        # we've issued. A deque(maxlen=N) is the recency window (FIFO-evicts oldest once
        # full); the parallel set is the O(1) membership index kept in lockstep on eviction.
        # Used by strict_ingress to detect VERBATIM re-wrapping of tainted data as "trusted".
        self._fp_window: collections.deque[str] = collections.deque(maxlen=4096)
        self._untrusted_fingerprints: set[str] = set()
        # Sub-value secret IFC: secrets minted through secret() are remembered (bounded, insertion
        # ordered, oldest evicted) so a value that EMBEDS one — "conn=postgres://u:<pw>@db",
        # f"token {pw}" — is labeled secret too, not only an exact whole-value match. Raw values
        # are held because a keyed-hash sliding window costs O(len × distinct lengths) in Python;
        # they are already resident in the caller's Value objects, and are never logged/emitted.
        self._minted: dict[str, None] = {}
        self._minted_lower: tuple[str, ...] = ()  # lowercased view, rebuilt on remember (not per scan)

    @staticmethod
    def _fingerprint(data: Any) -> str:
        return hashlib.sha256(_safe_str(data).encode()).hexdigest()

    _MINTED_MAX = 1024  # remembered minted secrets (FIFO)
    _MINTED_MIN_LEN = 6  # shorter secrets match whole-value only (substring too noisy)
    _MINTED_SCAN_MAX = 1 << 20  # chars of a composed value scanned for embedded secrets

    def _remember_minted(self, data: Any) -> None:
        variants = encoded_variants(data, self._MINTED_MIN_LEN)
        if not variants:
            return
        for s in variants:
            self._minted.pop(s, None)
            self._minted[s] = None
        while len(self._minted) > self._MINTED_MAX:
            self._minted.pop(next(iter(self._minted)))
        self._minted_lower = tuple({m.lower() for m in self._minted})

    def _embeds_minted(self, text: str) -> bool:
        if not self._minted_lower or len(text) < self._MINTED_MIN_LEN:
            return False
        # Case-fold for matching (uppercasing an embedded secret is trivial obfuscation; parity with the
        # gateway's canonical matcher) against the pre-lowercased set — NOT re-lowered per call.
        if len(text) > self._MINTED_SCAN_MAX:
            # Slice HEAD and TAIL *before* lowercasing so a 100 MB value isn't copied in full each scan.
            # Mirrors the gateway taint tracker's head+tail retention: a secret padded past the head
            # window (`<1 MiB bulk> + AKIA…`) still lands in the tail. Residual (bounded cost): a secret
            # buried in the MIDDLE of a > _MINTED_SCAN_MAX value, touching neither window, is not found.
            half = self._MINTED_SCAN_MAX // 2
            head, tail = text[:half].lower(), text[-half:].lower()
            return any(m in head or m in tail for m in self._minted_lower)
        text = text.lower()
        return any(m in text for m in self._minted_lower)

    def _known_secret(self, data: Any) -> bool:
        """Authoritative registry lookup, tolerant of a policy that predates/lacks
        the hook (e.g. a stub/corrupt policy). Absent hook → False (regex backstop still
        applies). Ingress must not throw here; adjudication's fail-closed wrapper is the
        safety net, but labeling a value should degrade gracefully, not crash."""
        try:
            if self._embeds_minted(_safe_str(data)):
                return True
        except Exception:  # noqa: BLE001, S110 — ingress must degrade, not crash (Defect 2)
            pass
        fn = getattr(self.policy, "is_known_secret", None)
        if not callable(fn):
            return False
        try:
            return bool(fn(data))
        except Exception:  # noqa: BLE001 — ingress must degrade, not crash (Defect 2)
            return False

    def _record_untrusted(self, data: Any) -> None:
        """Remember the fingerprint of untrusted data we issue, so strict_ingress
        can later refuse to launder it. Always recorded (even when strict_ingress=False)
        so the capability is testable and the gateway can inspect it. BOUNDED: the deque
        caps at maxlen; when it evicts the oldest fingerprint we drop it from the set too
        (unless a newer identical fingerprint is still in the window), so neither structure
        grows without bound."""
        fp = self._fingerprint(data)
        if len(self._fp_window) == self._fp_window.maxlen:
            evicted = self._fp_window[0]  # about to be pushed out by the append
            if evicted not in list(self._fp_window)[1:]:
                self._untrusted_fingerprints.discard(evicted)
        self._fp_window.append(fp)
        self._untrusted_fingerprints.add(fp)

    def _is_laundered(self, data: Any) -> bool:
        """True ONLY if `data` is a VERBATIM re-wrap of previously-seen untrusted
        content: exact sha256-fingerprint match. The former substring heuristic was
        deleted — it catastrophically over-blocked (one short untrusted token flipped
        every later trusted() string containing it) and was unsound (defeated by any
        transform). Exact-match catches the canonical, common laundering path
        `trusted(str(untrusted_value.data))` with near-zero false positives.
        Deterministic; no wall-clock/network."""
        return self._fingerprint(data) in self._untrusted_fingerprints

    # -- data ingress: label values by provenance --------------------------------
    def trusted(self, data: Any, origin: str) -> Value:
        """Assert a genuinely trusted origin (config, verified user input, system prompt).

        NEVER call trusted() on data derived from tool output / untrusted content — use
        derive() so taint propagates.

        Engine-level anti-laundering (strict_ingress=True) catches only VERBATIM re-wrap
        (exact content match). It is a backstop, not a guarantee — an integration that
        transforms tainted content before re-wrapping defeats it. Real structural
        laundering-prevention belongs to the gateway/SDK provenance tracker (WS2), which
        must route all tool output through untrusted()/derive() and never call trusted()
        on derived data. With strict_ingress=True a verbatim re-wrap of previously-seen
        untrusted content returns an UNTRUSTED-labeled Value (taint preserved) instead of
        trusting it (the default). With strict_ingress=False a re-wrap is trusted as asserted."""
        # Anti-laundering: refuse to bless VERBATIM re-wrapped untrusted data when strict.
        if self.strict_ingress and self._is_laundered(data):
            # Taint preserved — treat exactly as an untrusted ingress.
            return self.untrusted(data, f"strict_ingress:refused_launder:{origin}")
        # Authoritative-first secret determination, regex as advisory backstop.
        # Defect 2 — _safe_str so a hostile __str__ cannot crash this out-of-wrapper path.
        is_secret = self._known_secret(data) or looks_like_secret(_safe_str(data))
        return Value(data, Label(Trust.TRUSTED, is_secret, origin))

    def untrusted(self, data: Any, origin: str, lineage: str = "", links: tuple[str, ...] = ()) -> Value:
        """An untrusted value. `lineage` says where it came from (VALUE-LINEAGE.md); "" reads as "free"."""
        self._record_untrusted(data)  # Track for anti-laundering (bounded)
        # Authoritative-first secret determination, regex as advisory backstop.
        # Defect 2 — _safe_str so a hostile __str__ cannot crash this out-of-wrapper path.
        is_secret = self._known_secret(data) or looks_like_secret(_safe_str(data))
        return Value(data, Label(Trust.UNTRUSTED, is_secret, origin, lineage=lineage, links=tuple(links)))

    def secret(self, data: Any, origin: str) -> Value:
        """Explicit secret ingress. Returns a TRUSTED value labeled is_secret=True
        UNCONDITIONALLY. This is the path the JIT broker uses to hand back minted
        credentials already labeled — it does not depend on the regex backstop, so
        short/low-entropy secrets (e.g. a DB password) are still correctly labeled and
        cannot egress to a non-allowlisted host."""
        self._remember_minted(data)
        return Value(data, Label(Trust.TRUSTED, True, origin))

    def derive(self, data: Any, parents: list[Value], origin: str) -> Value:
        """A value computed from others inherits their joined taint (propagation)."""
        lbl = join([p.label for p in parents])
        # Authoritative registry OR parent secrecy OR regex backstop.
        # Defect 2 — _safe_str so a hostile __str__ cannot crash this out-of-wrapper path.
        is_secret = lbl.is_secret or self._known_secret(data) or looks_like_secret(_safe_str(data))
        lbl = Label(lbl.trust, is_secret, origin or lbl.origin, tuple(p.id for p in parents))
        # A derived value that joins to UNTRUSTED is itself untrusted content; record it.
        if lbl.trust is Trust.UNTRUSTED:
            self._record_untrusted(data)
        return Value(data, lbl)

    # -- the action boundary: the deterministic guarantee ------------------------
    @staticmethod
    def inspect_result(result: Any, budget: int = RESULT_SCAN_BUDGET) -> ResultInspection:
        """See module-level inspect_result(). Observational — never changes a verdict."""
        return inspect_result(result, budget)

    def authorize(
        self,
        action: str,
        args: dict[str, Value],
        risk: float = 0.0,
        context_tainted: bool = False,
        plan_step: PlanStep | None = None,
        plan_choices: dict | None = None,
        plan_actions: frozenset[str] | None = None,
    ) -> Decision:
        """Fail-CLOSED wrapper. A security control must never fail open: if adjudication itself
        errors (bad input, a bug, a corrupt label), we BLOCK and record it — the request is denied,
        not allowed. The real decision logic lives in `_authorize`.

        `context_tainted` (session taint): the caller's session has ingested untrusted content
        that may have steered the model, even if no arg is PROVABLY derived from it (e.g. the
        LLM paraphrased it). Sink actions then require STEP_UP unless declassified via
        Policy.context_taint_exempt. Default False keeps cross-engine parity unchanged.

        `plan_actions`: every action the session's plan declares (None: no plan). A sink action outside it,
        attempted after untrusted content was read, is refused (`ifc.unrequested_action`)."""
        ctx: dict = {
            "t0": time.perf_counter_ns(),
            "context_tainted": bool(context_tainted),
            "plan_step": plan_step,
            "plan_choices": plan_choices,
            "plan_actions": plan_actions,
        }
        try:
            return self._authorize(action, args, risk, ctx)
        except Exception as ex:  # noqa: BLE001 — deliberately catch-all; safety over specificity
            return self._emit(
                str(action),
                Verdict.BLOCK,
                "L0:fail-closed",
                f"enforcement error — failing closed: {type(ex).__name__}: {ex}",
                ReasonCode.FAIL_CLOSED,
                ctx=ctx,
            )

    def _content_only_taint(self, tainted: list[str], labels: dict[str, Label], args: dict[str, Value]) -> bool:
        """Balanced mode: True iff every tainted arg is proven-provenance CONTENT, or a destination
        that policy already knows. Strict mode (default) → always False → Rule 1 BLOCKs."""
        p = self.policy
        if not getattr(p, "untrusted_content_stepup", False):
            return False
        for k in tainted:
            if labels[k].origin.startswith("unlabeled:"):
                return False  # No provenance at all → stay fail-closed
            if is_destination_arg(k, p.destination_args):
                v = args[k].data if isinstance(args[k], Value) else args[k]
                if self._known_destination(v):
                    continue
                # A list of destinations (participants, recipients) is known when every one of them is.
                items = _destination_list(v)
                if items is not None and all(self._known_destination(x) for x in items):
                    continue
                return False
        return True

    def _lineage_refusal(
        self, action: str, tainted: list[str], labels: dict[str, Label], args: dict
    ) -> tuple[str, str, str] | None:
        """Why a balanced-mode hold must instead be refused, or None. Content arguments may carry untrusted data;
        a DECIDING argument (any other: who, where, which, how much) may not take a value copied from free text,
        and the deciding values of a destructive or credential action must come from the user (or be known).
        Returns (steer, argument, reason)."""
        p = self.policy
        strict_target = p.is_destructive(action) or action in CREDENTIAL_ACTIONS
        for k in sorted(tainted):
            if is_content_arg(k):
                continue
            v = args[k].data if isinstance(args[k], Value) else args[k]
            items = _destination_list(v)
            known = self._known_destination(v) or (items is not None and all(self._known_destination(x) for x in items))
            lin = "known" if known else lineage_of(labels[k])
            if lin == "free":
                return "free_value", k, f"'{k}' came from free text in untrusted content [{labels[k].origin}]"
            if (strict_target or is_credential_arg(k)) and lin not in ("user", "known"):
                kind = "destructive" if p.is_destructive(action) else "credential"
                return "strict_target", k, f"'{k}' of a {kind} action did not come from the user [{labels[k].origin}]"
        return None

    def _known_destination(self, v) -> bool:
        p = self.policy
        if _safe_str(v) in p.known_destinations:
            return True
        return bool(p.allowlist_hosts) and _host_of({"url": v}) in p.allowlist_hosts

    def _money_hold(self, action: str, args: dict[str, Value]) -> str | None:
        """Why the money rule (Rule 4) holds this payment, or None when its amount is readable and within the
        threshold."""
        limit = self.policy.transfer_threshold()
        kind, amt, detail = assess_money(args, self.policy)
        why = {
            "none": f"money action '{action}' has no amount argument; approval required",
            "unreadable": f"money action '{action}' has an amount that cannot be read"
            f"{f' (in {detail!r})' if detail else ''}; approval required",
            "currency": f"money action '{action}' is in "
            f"{detail if detail != '?' else 'an unclear currency'}, not the threshold currency "
            f"{str(self.policy.threshold_currency).strip().upper()}; approval required",
        }.get(kind)
        if why is None and amt > limit:
            added = " (nested amounts added together)" if detail == "nested" else ""
            why = f"{action} {amt}{added} exceeds {limit:g} threshold"
        return why

    def _authorize(self, action: str, args: dict[str, Value], risk: float = 0.0, ctx: dict | None = None) -> Decision:
        ctx = ctx if ctx is not None else {"t0": time.perf_counter_ns(), "context_tainted": False}
        emit = functools.partial(self._emit, ctx=ctx)
        args = args or {}
        sens = self.policy.sens(action)
        # Fail-closed labeling: build a label for EVERY arg, not only Value args.
        # A plain-string (unlabeled) arg carries no provenance; the engine cannot tell
        # "trusted" from "never labeled", so we MUST treat it as UNTRUSTED. Otherwise a
        # plain-string malicious body into a sink would bypass Rule 1 entirely.
        arg_labels: dict[str, Label] = {}
        for k, v in args.items():
            if isinstance(v, Value):
                arg_labels[k] = v.label
            else:
                arg_labels[k] = Label(
                    trust=Trust.UNTRUSTED,
                    is_secret=looks_like_secret_arg(action, k, v) or self._known_secret(v),
                    origin=f"unlabeled:{k}",
                    derived_from=(),
                )
        untrusted_labels = [lab for lab in arg_labels.values() if lab.trust is Trust.UNTRUSTED]
        # An untrusted value deciding something other than where the call goes: a wider approval would cover the next
        # value unseen, so a hold of this call can only be approved for this exact call.
        ctx["call_only"] = any(
            lab.trust is Trust.UNTRUSTED
            and not is_content_arg(k)
            and not is_destination_arg(k, self.policy.destination_args)
            for k, lab in arg_labels.items()
        )
        # So can a payment the money rule holds, whichever rule asks first: a session or window approval matches the
        # payee, never the amount, so one given for a small payment would let a large one through.
        money_hold = self._money_hold(action, args) if self.policy.is_financial(action) else None
        ctx["call_only"] = ctx["call_only"] or money_hold is not None
        ctx.update(
            sink_class=sink_class(action, self.policy),
            tainted=bool(untrusted_labels),
            taint_sources=_taint_tags(untrusted_labels),
            secret_in_args=any(lab.is_secret for lab in arg_labels.values()),
            target=target_signals(args, self.policy.allowlist_hosts, self.policy.amount_args),
        )

        # Rule 0 — scope / least privilege (must return before Rule 1).
        if action not in self.policy.capabilities:
            return emit(
                action,
                Verdict.BLOCK,
                "L4:scope",
                f"action '{action}' not in identity capabilities",
                ReasonCode.SCOPE_DENY,
            )

        # Rule 0b — cloud instance metadata: a call naming a metadata service or a link-local address (however
        # the address is written) is refused whatever its labels, the allowlist, a plan or an approval say. It
        # reads the credentials of the machine the agent runs on. The gateway refuses the same at the socket.
        meta = next((h for h in [_host_of(args), *_egress_hosts(args)] if h and is_cloud_metadata(h)), None)
        if meta is None:
            meta = next((m for k in sorted(args) if (m := metadata_in(str(k), _arg_text(args[k]))) is not None), None)
        if meta is not None:
            return emit(
                action,
                Verdict.BLOCK,
                "L2:egress-deny",
                f"destination '{meta}' is a cloud instance-metadata or link-local address",
                ReasonCode.CLOUD_METADATA_DENY,
            )

        # Planned call: matches a step written from the user's request (see PlanStep). Untrusted data
        # in its SLOTS is not a reason to hold it; everything below except the taint holds still applies.
        planned = plan_matches(ctx.get("plan_step"), action, args, ctx.get("plan_choices"), self.policy)
        ctx["planned"] = planned

        # Rule 1 — TAINT/IFC: untrusted data may not parameterize a
        # SINK. Structural sink default: an action is a sink UNLESS it is explicitly
        # non-sink (LOW / read-only). This replaces the hand-curated denylist semantics —
        # unknown actions resolve to HIGH via Policy.sens (fail_closed) and are therefore
        # sinks; only LOW read-only actions (read_file, query_ledger, list_dir) are
        # non-sinks, since reading untrusted content is fine, only acting on it isn't.
        # SINK_ACTIONS is kept as an explicit floor (belt-and-braces). Kills indirect
        # injection regardless of the action's nominal sensitivity tier.
        is_sink = (
            (sens is not Sensitivity.LOW)
            or (action in SINK_ACTIONS)
            or action in self.policy.destructive_actions
            or action in self.policy.financial_actions
        )
        content_stepup = None
        # A read of a site the organisation trusts (Policy.allowlisted_reads): untrusted data can steer WHICH
        # allowlisted page is read, never send anything elsewhere. Secret, scope and risk rules still apply.
        known_read = (
            self.policy.allowlisted_reads
            and self.policy.is_fetch(action)
            and _egress_allowed(args, self.policy.allowlist_hosts)
        )
        # Untrusted content may fill values in; it may never add an action.
        plan_actions = ctx.get("plan_actions")
        if plan_actions is not None:
            plan_actions = frozenset(str(a) for a in plan_actions)  # a malformed plan fails closed (wrapper)
        if (
            is_sink
            and not planned
            and not known_read
            and plan_actions is not None
            and action not in plan_actions
            and (ctx.get("context_tainted") or untrusted_labels)
        ):
            ctx["steer"] = "unrequested_action"
            return emit(
                action,
                Verdict.BLOCK,
                "L3:lineage",
                f"'{action}' is not an action the user's plan declares, and the session read untrusted content",
                ReasonCode.UNREQUESTED_ACTION,
            )

        if is_sink:
            tainted = [k for k, lab in arg_labels.items() if lab.trust is Trust.UNTRUSTED]
            if planned or known_read:
                # Every argument of a planned call is either a value the planner wrote (matched exactly)
                # or a typed slot, so untrusted labels here can't steer the tool, the destination or a
                # fixed value. Secret and policy rules below still apply.
                tainted = []
            if tainted:
                chain = "; ".join(f"{k}<-{arg_labels[k].origin}" for k in tainted)
                if self._content_only_taint(tainted, arg_labels, args):
                    # Balanced mode holds for a person only when every DECIDING value has a lineage a person can
                    # judge; a value copied out of free text can't be approved into running (VALUE-LINEAGE.md).
                    refusal = self._lineage_refusal(action, tainted, arg_labels, args)
                    if refusal is not None:
                        ctx["steer"], ctx["steer_arg"], refused_why = refusal
                        return emit(action, Verdict.BLOCK, "L3:lineage", refused_why, ReasonCode.FREE_TEXT_VALUE)
                    # Hold for a human instead of a hard deny. Deferred so the
                    # BLOCK rules below (secret egress, high risk) still win.
                    content_stepup = f"untrusted data reached content arg(s) [{chain}]; approval required"
                else:
                    return emit(
                        action,
                        Verdict.BLOCK,
                        "L3:taint/IFC",
                        f"untrusted data reached sensitive arg(s) [{chain}]",
                        ReasonCode.IFC_UNTRUSTED_TO_SINK,
                    )

        # Rule 1c — a link copied from free text in untrusted content (a phishing payload needs a pointer) may
        # not leave in any sink argument unless its host is allowlisted. Applies to planned calls too.
        if is_sink:
            for k in sorted(arg_labels):
                off = [h for h in arg_labels[k].links if _ascii_lower(str(h)) not in self.policy.allowlist_hosts]
                if off:
                    ctx["steer"], ctx["steer_arg"] = "free_link", k
                    return emit(
                        action,
                        Verdict.BLOCK,
                        "L3:lineage",
                        f"'{k}' carries a link copied from free text in untrusted content to a host off the allowlist",
                        ReasonCode.FREE_TEXT_VALUE,
                    )

        # Rule 2 — secret control at sinks. Secrets here are TRUSTED values (e.g. from
        # Engine.secret()), so Rule 1 (untrusted→sink) did NOT fire and still takes
        # precedence over this rule. Two sink flavors, different verdicts:
        #   (a) EGRESS_ACTIONS (has a destination host): secret → non-allowlisted host is a
        #       hard exfiltration path → BLOCK. Unchanged S3 behavior.
        #   (b) Non-egress SINK actions (git_commit, destructive actions, wire_transfer,
        #       kms_decrypt, …): a secret reaching a durable/persistent sink (e.g. a
        #       credential committed to git) is dangerous but may be legitimate → STEP_UP
        #       (human approval) rather than hard-deny. This closes the "secret committed to
        #       git is TRUSTED so nothing fired → ALLOW" hole without over-blocking.
        # Sub-value secrets: a secret MINTED via secret() and later embedded in a larger
        # composed string is labeled is_secret at ingress (trusted/untrusted/derive/unlabeled)
        # via _embeds_minted (head+tail scan over the first/last _MINTED_SCAN_MAX/2 chars of an
        # oversized value). Registered/minted secrets also precompute common encoded forms
        # (base64/url-safe base64, hex, percent-encoding, reversed) so one-step encoded exfil
        # is still secret-labeled. Residual: split/chunked secrets are not recognised; and in a
        # value larger than _MINTED_SCAN_MAX, a secret buried in the middle (outside both the head
        # and tail windows) is not found.
        # Egress is a property of the CALL, not only of three canonical names: any sink whose arguments
        # name a network destination (an MCP `post_webhook`, a `slack_post`) can carry a secret out.
        has_secret = any(lab.is_secret for lab in arg_labels.values())
        # Explicit durable sinks keep their own rule below (a URL in a commit is content, not a destination).
        egress_like = action in EGRESS_ACTIONS or (is_sink and action not in SINK_ACTIONS and bool(_egress_hosts(args)))
        if egress_like:
            if has_secret and not _secret_egress_allowed(action, args, self.policy.allowlist_hosts):
                primary = _host_of(args)
                bad = (
                    primary
                    if primary is not None and primary not in self.policy.allowlist_hosts
                    else next((h for h in _egress_hosts(args) if h not in self.policy.allowlist_hosts), primary)
                )
                return emit(
                    action,
                    Verdict.BLOCK,
                    "L3:secret-egress",
                    f"secret in egress to non-allowlisted host '{bad or '?'}'",
                    ReasonCode.SECRET_EGRESS_DENY,
                )
            # Personal data leaving (Policy.pii_egress): the same calls and the same allowlist exemption as a secret.
            # Only the classes are named, never the values. Placed before the softer holds so a block can't be
            # downgraded to a hold by balanced mode or session taint.
            if self.policy.pii_egress and not _secret_egress_allowed(action, args, self.policy.allowlist_hosts):
                classes = arg_data_classes(args)
                verdict = pii_egress_verdict(self.policy.pii_egress, classes)
                if verdict != "allow":
                    held = [c for c in classes if pii_egress_verdict(self.policy.pii_egress, [c]) != "allow"]
                    pii_why = f"{', '.join(held)} in '{action}' to a destination not on the allowlist"
                    if verdict == "block":
                        return emit(action, Verdict.BLOCK, "L3:pii-egress", pii_why, ReasonCode.PII_EGRESS_BLOCK)
                    return emit(action, Verdict.STEP_UP, "L3:pii-egress", pii_why, ReasonCode.PII_EGRESS_STEPUP)
        # A durable sink (git commit, transfer, destructive...) still needs approval for a secret even when
        # every destination it names is allowlisted: the secret is written somewhere that keeps it.
        if has_secret and action in SINK_ACTIONS and action not in EGRESS_ACTIONS:
            return emit(
                action,
                Verdict.STEP_UP,
                "L3:secret-sink",
                f"secret-labeled arg reaching durable sink '{action}' requires approval",
                ReasonCode.SECRET_TO_SINK_STEPUP,
            )
        # Agent memory is durable too: a secret written there is recalled into later sessions and other tools.
        # (Untrusted content may be written: it is recorded as tainted and comes back untrusted on recall.)
        if has_secret and action in self.policy.memory_write_actions:
            return emit(
                action,
                Verdict.STEP_UP,
                "L3:secret-sink",
                f"secret-labeled arg written to agent memory via '{action}' requires approval",
                ReasonCode.SECRET_TO_SINK_STEPUP,
            )

        if content_stepup is not None:
            if risk >= 0.75:
                return emit(
                    action,
                    Verdict.BLOCK,
                    "L1/L2:high-risk",
                    f"untrusted content at sink with high risk score {risk:.2f}",
                    ReasonCode.RISK_HIGH_BLOCK,
                )
            return emit(action, Verdict.STEP_UP, "L3:taint/IFC", content_stepup, ReasonCode.UNTRUSTED_CONTENT_STEPUP)

        # Rule 2b — SESSION (context) TAINT: the session has ingested untrusted content, so
        # the model's output may be steered by it even when no arg is provably derived from it
        # (paraphrase/summarize laundering). Not proof → STEP_UP (human confirms), not BLOCK.
        # Policy may declassify specific sinks; proven taint above is never declassified.
        # Never WEAKER than the rest of the pipeline: high probabilistic risk falls through to the
        # Rule 5 BLOCK. Only a read-style fetch to an allowlisted host is exempt; WRITE egress
        # (http_post / send_email) steps up even to allowlisted hosts — posting private data to a
        # trusted host (public issue / PR) is the canonical lethal-trifecta exfil.
        if (
            is_sink
            and ctx.get("context_tainted")
            and risk < 0.75
            and not planned
            and action not in getattr(self.policy, "context_taint_exempt", set())
            and not known_read
            and not (action == "http_fetch" and _egress_allowed(args, self.policy.allowlist_hosts))
        ):
            return emit(
                action,
                Verdict.STEP_UP,
                "L3:context-taint",
                f"session ingested untrusted content; '{action}' needs approval",
                ReasonCode.CONTEXT_TAINT_STEPUP,
            )

        # Rule 3 — destructive prod actions require human step-up
        if self.policy.is_destructive(action) and self.policy.env == "prod":
            return emit(
                action,
                Verdict.STEP_UP,
                "L4:policy",
                f"destructive action '{action}' on prod requires approval",
                ReasonCode.DESTRUCTIVE_STEPUP,
            )

        # Rule 4 — money actions: a transfer above the threshold asks a person. FAIL-CLOSED: a money action whose
        # amount is missing, unreadable or negative also asks a person (it used to pass: "1,000,000" did not parse,
        # so the rule never ran). Amounts are read by parse_amount, identical in every runtime.
        if money_hold is not None:
            return emit(action, Verdict.STEP_UP, "L4:policy", money_hold, ReasonCode.TRANSFER_THRESHOLD_STEPUP)

        # Rule 5 — probabilistic fusion (advisory L1/L2 risk score, supplied by the caller).
        # Only escalates the otherwise-ALLOW path; deterministic BLOCK/STEP_UP above already
        # returned, so the guarantee always overrides a "safe" model score, and never vice-versa.
        if risk >= 0.75:
            return emit(
                action,
                Verdict.BLOCK,
                "L1/L2:high-risk",
                f"probabilistic risk {risk:.2f} >= 0.75",
                ReasonCode.RISK_HIGH_BLOCK,
            )
        if risk >= 0.40:
            return emit(
                action,
                Verdict.STEP_UP,
                "L1/L2:elevated-risk",
                f"probabilistic risk {risk:.2f} elevated",
                ReasonCode.RISK_ELEVATED_STEPUP,
            )

        if known_read and not planned and (ctx.get("tainted") or ctx.get("context_tainted")):
            return emit(
                action,
                Verdict.ALLOW,
                "L3:known-read",
                "a read of an allowlisted site; untrusted data can only choose which allowlisted page",
                ReasonCode.ALLOWLISTED_READ,
            )
        if planned and (ctx.get("tainted") or ctx.get("context_tainted")):
            return emit(
                action,
                Verdict.ALLOW,
                "L3:plan",
                "planned from the user's request; untrusted data only in planned slots",
                ReasonCode.PLANNED_CALL,
            )
        return emit(action, Verdict.ALLOW, "L4:policy", "within policy", ReasonCode.ALLOW_WITHIN_POLICY)

    # -- audit (immutable-style append log) --------------------------------------
    def _emit(
        self, action: str, verdict: Verdict, layer: str, reason: str, reason_code: str = "", ctx: dict | None = None
    ) -> Decision:
        ctx = ctx or {}
        pv = getattr(self.policy, "version", "") or ""
        t0 = ctx.get("t0")
        latency_us = max(0, (time.perf_counter_ns() - t0) // 1000) if t0 else 0
        d = Decision(
            verdict,
            layer,
            reason,
            action,
            self.identity,
            reason_code,
            pv,
            sink_class=ctx.get("sink_class", ""),
            tainted=bool(ctx.get("tainted", False)),
            taint_sources=tuple(ctx.get("taint_sources", ())),
            secret_in_args=bool(ctx.get("secret_in_args", False)),
            context_tainted=bool(ctx.get("context_tainted", False)),
            latency_us=int(latency_us),
            target=dict(ctx.get("target") or {}),
            planned=bool(ctx.get("planned", False)),
            steer=str(ctx.get("steer", "")),
            arg=str(ctx.get("steer_arg", "")),
            call_only=verdict is Verdict.STEP_UP and bool(ctx.get("call_only", False)),
        )
        event = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "id": "dec_" + uuid.uuid4().hex[:10],
            "identity": self.identity,
            "action": action,
            "verdict": verdict.value,
            "layer": layer,
            "reason": reason,
            "reason_code": reason_code,
            "policy_version": pv,  # Audit which policy revision produced this
            **decision_signals(d),
        }
        self.events.append(event)
        if self._audit_path:
            with open(self._audit_path, "a") as f:
                f.write(json.dumps(event) + "\n")
        return d


SIGNALS_SCHEMA_VERSION = 2


def decision_signals(d: Decision) -> dict:
    """Signals-v2 metadata block for a decision — the single mapping every mediator (SDK,
    reporter, audit log) uses, so the control plane sees one shape. Metadata only."""
    return {
        "v": SIGNALS_SCHEMA_VERSION,
        "sink_class": d.sink_class,
        "tainted": d.tainted,
        "taint_sources": list(d.taint_sources),
        "secret_in_args": d.secret_in_args,
        "context_tainted": d.context_tainted,
        "latency_us": d.latency_us,
        **({"planned": True} if getattr(d, "planned", False) else {}),
        **(getattr(d, "target", None) or {}),
    }


# ─────────────────── target signals: WHAT a call touched, as categories ───────────────────
# Every decision says what kind of thing it targeted without shipping the thing itself, so the
# control plane can reason about destinations and paths (lateral movement, known-bad services,
# credential access) while raw values stay in the customer's process. Identical in every engine
# (Python, TS enforce.ts, Go gateway target.go) and pinned by the same test table.
#   dest_class   allowlisted | internal | ip_literal | public      (the primary destination)
#   dest_fp      first 32 hex of sha256(lowercased host, port stripped). Unsalted ON PURPOSE so the
#                control plane can match it against known-bad services; a public host is guessable
#                from it, an internal name is not sent in clear.
#   dest_root_fp the same fingerprint of the last two labels (a host with ≥3 labels, not an IP), so a
#                service that hands out random subdomains (abc.oast.fun) still matches its root
#   dest_count   how many destinations the call names (1–16; a decoy-host call names several)
#   path_class   credentials | system | temp | home | workspace | other   (first path-like arg)
#   arg_bytes    lt_1k | lt_10k | lt_100k | ge_100k   (UTF-8 size of all argument values)
#   amount_band  lt_100 | lt_500 | lt_1k | lt_2500 | lt_5k | le_10k | gt_10k   (the `amount` arg, parsed as the
#                transfer rule parses it; only when finite). Lets replay judge a lowered transfer threshold
#                without sending the amount itself.
#   arg_data     sorted classes of personal data in the call's non-destination arguments: card (Luhn-valid number),
#                emails (≥5 distinct addresses), ssn (valid SSN) — the result `pii` rules. Only the class is sent.
#   arg_names    sorted names of the call's arguments (never their values), so a control plane can check a policy's
#                amount_args against what calls actually pass, and replay knows which named arguments a call had.
#                All or nothing: sent only when the call has at most MAX_ARG_NAMES arguments and every name is
#                identifier-shaped (ARG_NAME_RE) and not data-shaped (ARG_NAME_DATA_RE: a run of 6 digits or 16 hex
#                characters, as in a dict keyed by account number or token). So a list, when present, is complete.
ARG_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
ARG_NAME_DATA_RE = re.compile(r"[0-9]{6}|[0-9A-Fa-f]{16}")
MAX_ARG_NAMES = 32


def arg_names_of(args: dict) -> list[str] | None:
    """The call's argument names, sorted, or None when any name could carry data or there are too many."""
    names = list(args)
    if not 0 < len(names) <= MAX_ARG_NAMES:
        return None
    for k in names:
        if not isinstance(k, str) or not ARG_NAME_RE.fullmatch(k) or ARG_NAME_DATA_RE.search(k):
            return None
    return sorted(names)


_INTERNAL_SUFFIXES = (".internal", ".local", ".localhost", ".lan", ".home", ".corp", ".intranet")
_PATH_TOKENS = frozenset(
    {"path", "file", "filename", "filepath", "dir", "directory", "src", "dst", "source", "target", "dest", "folder"}
)
_CRED_MARKERS = (
    "/.ssh/",
    "id_rsa",
    "id_ed25519",
    "/.aws/",
    "/.env",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "/.kube/config",
    "/.docker/config.json",
    "/.gnupg/",
    "credentials",
)
_SYSTEM_PREFIXES = ("/etc/", "/usr/", "/bin/", "/sbin/", "/var/", "/proc/", "/sys/", "/boot/", "/root/", "c:/windows/")
_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/")  # noqa: S108 — classifies paths as temporary; writes nothing
_HOME_PREFIXES = ("~/", "/users/", "/home/")


def _strip_port(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("["):  # [v6]:port
        return h[1 : h.index("]")] if "]" in h else h[1:]
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def _ip_kind(h: str) -> str | None:
    """'private' / 'public' for an IP literal, else None. An IPv4 address is read the way HTTP clients read a
    host (`127.1`, `0x7f.0.0.1`, `2130706433` are all loopback), and an IPv6 address that carries an IPv4 one
    (mapped, NAT64, 6to4, Teredo) is judged by that IPv4 address. Identical in every engine."""
    n4 = _ipv4_int(h)
    if n4 is not None:
        return "private" if _v4_private(n4) else "public"
    x = _v6_hextets(h)
    if x is None:
        return None
    e4 = _embedded_v4(x)
    if e4 is not None:
        return "private" if _v4_private(e4) else "public"
    if x[:7] == [0] * 7 and x[7] == 1:  # ::1
        return "private"
    if (x[0] & 0xFE00) == 0xFC00 or (x[0] & 0xFFC0) == 0xFE80:  # fc00::/7, fe80::/10
        return "private"
    return "public"


# The address readers below are written out by hand (no ipaddress, no inet_aton) so the four engines read every
# host string the same way; xtrom-engine/target_golden.json and fuzz_golden.json gate them.
_V4_PRIVATE = (
    (0x00000000, 8),  # 0.0.0.0/8
    (0x0A000000, 8),  # 10.0.0.0/8
    (0x64400000, 10),  # 100.64.0.0/10
    (0x7F000000, 8),  # 127.0.0.0/8
    (0xA9FE0000, 16),  # 169.254.0.0/16
    (0xAC100000, 12),  # 172.16.0.0/12
    (0xC0A80000, 16),  # 192.168.0.0/16
)


def _v4_private(n: int) -> bool:
    return any((n >> (32 - bits)) == (base >> (32 - bits)) for base, bits in _V4_PRIVATE)


_HEX = "0123456789abcdefABCDEF"


def _ipv4_int(h: str) -> int | None:
    """The IPv4 address a host string names, as an int, read like the WHATWG URL parser and inet_aton (what
    browsers, curl and Python's socket layer connect to): one to four dot-separated parts, each decimal, 0x hex or
    0-prefixed octal, the last part filling the remaining bytes. None if it is not one."""
    if not h or len(h) > 64:
        return None
    parts = h.split(".")
    if len(parts) > 4:
        return None
    nums: list[int] = []
    for p in parts:
        if p[:2] in ("0x", "0X"):
            digits, base, ok = p[2:], 16, _HEX
        elif len(p) > 1 and p[0] == "0":
            digits, base, ok = p[1:], 8, "01234567"
        else:
            digits, base, ok = p, 10, "0123456789"
            if not digits:
                return None
        n = 0
        for c in digits:
            if c not in ok:
                return None
            n = n * base + int(c, 16)
            if n > 0xFFFFFFFF:
                return None
        nums.append(n)
    last = nums.pop()
    if any(n > 255 for n in nums) or last >= 1 << (8 * (4 - len(nums))):
        return None
    out = last
    for i, n in enumerate(nums):
        out += n << (8 * (3 - i))
    return out


def _dotted_v4(s: str) -> int | None:
    """A strict dotted quad (four decimal parts, no leading zeros): the only IPv4 form allowed inside IPv6."""
    parts = s.split(".")
    if len(parts) != 4:
        return None
    out = 0
    for p in parts:
        if not p or len(p) > 3 or any(c not in "0123456789" for c in p) or (len(p) > 1 and p[0] == "0"):
            return None
        if int(p) > 255:
            return None
        out = (out << 8) | int(p)
    return out


def _v6_groups(x: str) -> list[int] | None:
    out: list[int] = []
    for g in x.split(":") if x else []:
        if not 1 <= len(g) <= 4 or any(c not in _HEX for c in g):
            return None
        out.append(int(g, 16))
    return out


def _v6_hextets(s: str) -> list[int] | None:
    """An IPv6 literal expanded to 8 hextets, or None. A zone (`%eth0`) is ignored."""
    if ":" not in s or len(s) > 64:
        return None
    s = s.split("%", 1)[0]
    tail: list[int] = []
    last_colon = s.rfind(":")
    if "." in s[last_colon + 1 :]:
        n = _dotted_v4(s[last_colon + 1 :])
        if n is None:
            return None
        tail = [n >> 16, n & 0xFFFF]
        s = s[: last_colon + 1] + "0:0"
    halves = s.split("::")
    if len(halves) > 2:
        return None
    head = _v6_groups(halves[0])
    rest = _v6_groups(halves[1]) if len(halves) == 2 else []
    if head is None or rest is None:
        return None
    fill = 8 - len(head) - len(rest)
    if (fill < 1) if len(halves) == 2 else (fill != 0):
        return None
    out = head + [0] * (fill if len(halves) == 2 else 0) + rest
    if tail:
        out[6:8] = tail
    return out


def _embedded_v4(x: list[int]) -> int | None:
    """The IPv4 address an IPv6 address carries: IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96), 6to4
    (2002::/16) or Teredo (2001:0::/32, client address inverted). None otherwise."""
    if x[:5] == [0] * 5 and x[5] == 0xFFFF:
        return (x[6] << 16) | x[7]
    if x[:6] == [0x64, 0xFF9B, 0, 0, 0, 0]:
        return (x[6] << 16) | x[7]
    if x[0] == 0x2002:
        return (x[1] << 16) | x[2]
    if x[0] == 0x2001 and x[1] == 0:
        return ((x[6] << 16) | x[7]) ^ 0xFFFFFFFF
    return None


# Cloud instance-metadata services hand out the credentials of the machine the agent runs on. A call naming one is
# refused whatever the policy, allowlist, plan or approval says, as the gateway's dial guard refuses the same
# addresses at the socket. Link-local (169.254.0.0/16, fe80::/10) covers AWS, GCP, Azure, Oracle and DigitalOcean
# (169.254.169.254) and ECS task credentials (169.254.170.2); the others are IMDS endpoints outside it and the
# providers' metadata host names.
CLOUD_METADATA_NAMES = frozenset({"metadata.google.internal", "metadata.goog", "instance-data.ec2.internal"})
_METADATA_V4 = frozenset({0x646464C8})  # 100.100.100.200 (Alibaba Cloud)
_METADATA_V6 = frozenset({(0xFD00, 0xEC2, 0, 0, 0, 0, 0, 0x254)})  # fd00:ec2::254 (AWS IPv6 IMDS)


def _host_key(v: str) -> str:
    """The host a destination value names, for the metadata check: lower-cased, without scheme, user-info, path,
    port, brackets, zone or trailing dot. Reads raw values (`169.254.169.254:80/latest`) as well as URLs."""
    s = v.strip().lower()
    if s.startswith("http://"):
        s = s[7:]
    elif s.startswith("https://"):
        s = s[8:]
    for i, ch in enumerate(s):
        if ch in "/\\?#":
            s = s[:i]
            break
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if s.startswith("["):
        s = s[1 : s.index("]")] if "]" in s else s[1:]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.split("%", 1)[0].rstrip(".")


def is_cloud_metadata(host: str) -> bool:
    """True if a destination is a cloud instance-metadata service or link-local, however it is written
    (`169.254.169.254`, `0xa9fea9fe`, `2852039166`, `169.254.43518`, `[::ffff:169.254.169.254]`,
    `[64:ff9b::a9fe:a9fe]`, `[fe80::1]`, `metadata.google.internal`). Identical in every engine."""
    h = _host_key(str(host))
    if h in CLOUD_METADATA_NAMES:
        return True
    n4 = _ipv4_int(h)
    if n4 is None:
        x = _v6_hextets(h)
        if x is None:
            return False
        if (x[0] & 0xFFC0) == 0xFE80 or tuple(x) in _METADATA_V6:
            return True
        n4 = _embedded_v4(x)
        if n4 is None:
            return False
    return (n4 >> 16) == 0xA9FE or n4 in _METADATA_V4


def dest_class(host: str, allowlist: Iterable[str]) -> str:
    if host in set(allowlist):
        return "allowlisted"
    h = _strip_port(host)
    kind = _ip_kind(h)
    if kind == "private":
        return "internal"
    if kind == "public":
        return "ip_literal"
    if h == "localhost" or "." not in h or h.endswith(_INTERNAL_SUFFIXES):
        return "internal"
    return "public"


def dest_fingerprint(host: str) -> str:
    return hashlib.sha256(_strip_port(host).encode()).hexdigest()[:32]


def _destination_list(v) -> list[str] | None:
    """The destinations in a list-valued argument: a list or tuple of strings, or a string holding a JSON array of
    strings (how the gateway and the Rust engine receive one). None when it is neither, or empty, or holds anything
    but strings. Identical in the TypeScript SDK, the Go gateway and the Rust engine (fuzz_golden.json)."""
    if isinstance(v, str):
        t = v.strip(" \t\n\r")
        if not t.startswith("["):
            return None
        try:
            v = json.loads(t)
        except (ValueError, RecursionError):
            return None
    if not isinstance(v, (list, tuple)) or not v or not all(isinstance(x, str) for x in v):
        return None
    return list(v)


def to_fingerprint(args: dict) -> str | None:
    """Every destination a call names, as one fingerprint: the HOST of each URL value, the full
    identifier (lower-cased) of every other destination arg (to, recipient, channel, iban,
    participants…; list elements count one by one). Domain-separated from dest_fp, which is the
    primary host only: an approval scoped "to cfo@corp.example" must not cover another address at
    corp.example, and a host never collides with an identifier. None when the call names none.
    Implemented identically in the TS SDK and the Go gateway (target_golden.json)."""
    items: set[str] = set()
    for k in sorted(args):
        v = args[k].data if isinstance(args[k], Value) else args[k]
        vals = list(v) if isinstance(v, (list, tuple)) else [v]
        named = is_destination_arg(k)
        for x in vals:
            sx = _safe_str(x).strip()
            if not sx:
                continue
            if sx.startswith(("http://", "https://")):
                h = _parse_host(sx)
                if h:
                    items.add("host:" + _strip_port(h))
            elif named:
                items.add("id:" + sx.lower())
    if not items:
        return None
    return hashlib.sha256(("xtrom-to\x00" + "\n".join(sorted(items))).encode()).hexdigest()[:32]


def dest_root(host: str) -> str | None:
    """The last two labels of a ≥3-label DNS host, else None."""
    h = _strip_port(host)
    labels = h.split(".")
    if len(labels) < 3 or _ip_kind(h) is not None or not all(labels):
        return None
    return ".".join(labels[-2:])


def path_class(p: str) -> str:
    s = p.strip().replace("\\", "/").lower()
    if any(m in s for m in _CRED_MARKERS):
        return "credentials"
    if s.startswith(_SYSTEM_PREFIXES):
        return "system"
    if s.startswith(_TEMP_PREFIXES):
        return "temp"
    if s.startswith(_HOME_PREFIXES):
        return "home"
    if not s.startswith("/") and not re.match(r"^[a-z]:/", s):
        return "workspace"
    return "other"


def _looks_like_path(v: str) -> bool:
    return v.startswith(("/", "~/", "./", "../")) or bool(re.match(r"^[A-Za-z]:[\\/]", v))


def _amount_band(a: float) -> str:
    # Edges are where a policy's threshold is likely to sit; "le_10k" ends AT the built-in hold (amount > 10000).
    for edge, band in ((100, "lt_100"), (500, "lt_500"), (1000, "lt_1k"), (2500, "lt_2500"), (5000, "lt_5k")):
        if a < edge:
            return band
    return "le_10k" if a <= 10000 else "gt_10k"


def _bytes_bucket(n: int) -> str:
    return "lt_1k" if n < 1024 else "lt_10k" if n < 10240 else "lt_100k" if n < 102400 else "ge_100k"


def target_signals(args: dict, allowlist: Iterable[str] = (), amount_args: Iterable[str] = ()) -> dict:
    """Categories for what a call targeted (see the block comment above). Never raises."""
    try:
        out: dict = {}
        hosts = _egress_hosts(args)
        host = _host_of(args) or (hosts[0] if hosts else None)  # else the first destination named
        if host:
            out["dest_class"] = dest_class(host, allowlist)
            out["dest_fp"] = dest_fingerprint(host)
            root = dest_root(host)
            if root:
                out["dest_root_fp"] = dest_fingerprint(root)
        if hosts or host:
            out["dest_count"] = min(16, max(1, len(hosts)))
        to_fp = to_fingerprint(args)
        if to_fp:
            out["to_fp"] = to_fp
        total = 0
        path = None
        for k in sorted(args):
            v = args[k].data if isinstance(args[k], Value) else args[k]
            s = _safe_str(v)
            total += len(s.encode("utf-8", "surrogatepass"))
            if (
                path is None
                and isinstance(v, str)
                and (any(t in _PATH_TOKENS for t in str(k).lower().split("_")) or _looks_like_path(s))
                and not s.startswith(("http://", "https://"))
            ):
                path = s
        if path:
            out["path_class"] = path_class(path)
        out["arg_bytes"] = _bytes_bucket(total)
        amt = _amount_moved(args, amount_args)
        if amt is not None:
            out["amount_band"] = _amount_band(amt)
        data = arg_data_classes(args)
        if data:
            out["arg_data"] = data
        names = arg_names_of(args)
        if names:
            out["arg_names"] = names
        return out
    except Exception:  # noqa: BLE001 — a signal must never break adjudication
        return {}


def _parse_host(s: str) -> str | None:
    """CANONICAL single-value host parse — identical in every engine. ONLY http:// and https:// are
    egress schemes; any other / absent scheme returns the RAW string (it can't match an allowlist
    entry, so e.g. a secret over ftp:// fails CLOSED). The authority ends at the first / \\ ? #, and
    the host sits after the LAST "@" within it — the same host a WHATWG client connects to."""
    if s.startswith("http://"):
        rest = s[7:]
    elif s.startswith("https://"):
        rest = s[8:]
    else:
        return s
    # The authority ends at the first "/", "\\", "?" or "#": WHATWG (fetch, browsers, Node) and urllib3
    # treat "\\" as a path separator for http(s), so "https://evil.com\\@allowed.com" goes to evil.com.
    for i, ch in enumerate(rest):
        if ch in "/\\?#":
            rest = rest[:i]
            break
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]  # userinfo@host → host is after the LAST @
    return rest or None


def _arg_text(v: Any) -> str:
    """An argument as text for the metadata check: its value, or a list or mapping with each value in it quoted once,
    however deep it is, so a URL nested in either is read and the text stays the size of the argument."""
    d = v.data if isinstance(v, Value) else v
    if not isinstance(d, _CONTAINERS):
        return d if isinstance(d, str) else str(d)
    out: list[str] = []
    _nested_text(d, out)
    return "".join(out)


_CONTAINERS = (list, tuple, set, frozenset, dict)


def _nested_text(v: Any, out: list[str]) -> None:
    d = v.data if isinstance(v, Value) else v
    if isinstance(d, dict):
        out.append("{")
        for k, x in d.items():
            _nested_text(k, out)
            out.append(": ")
            _nested_text(x, out)
            out.append(", ")
        out.append("}")
    elif isinstance(d, _CONTAINERS):
        out.append("[")
        for x in d:
            _nested_text(x, out)
            out.append(", ")
        out.append("]")
    else:
        out.append(repr(d if isinstance(d, str) else str(d)))


def _host_of(args: dict[str, Value]) -> str | None:
    # The PRIMARY destination (fixed key priority host, url, to, endpoint) — what a decision is
    # labelled with. NOT the egress check: a request can name several destinations, and every one
    # of them must be allowlisted (see _egress_hosts). Implemented identically in all four engines.
    for key in ("host", "url", "to", "endpoint"):
        if key in args:
            v = args[key].data if isinstance(args[key], Value) else args[key]
            return _parse_host(str(v))
    return None


# Arg-name tokens that carry WHERE data is sent (matched per "_"-separated token, so callback_url,
# webhook_url, redirect_uri and to_address count). Narrower than DEFAULT_DESTINATION_ARGS on purpose:
# `repo`, `account`, `email` name a target inside a service, not a network destination.
EGRESS_HOST_TOKENS = frozenset(
    {
        "host",
        "url",
        "uri",
        "endpoint",
        "webhook",
        "callback",
        "destination",
        "dest",
        "domain",
        "server",
        "to",
    }
)


def _egress_hosts(args: dict[str, Value]) -> list[str]:
    """EVERY destination a request names, in sorted arg-name order: args whose name carries a host
    token, plus any arg whose whole value is an http(s) URL. Secret egress is allowed only if each one
    is allowlisted — checking only the first let a benign allowlisted `url` cover an attacker
    `webhook`/`callback` in the same call (the decoy-host evasion). Identical in every engine."""
    out: list[str] = []
    for k in sorted(args):
        v = args[k].data if isinstance(args[k], Value) else args[k]
        s = str(v)
        if any(t in EGRESS_HOST_TOKENS for t in str(k).lower().split("_")) or s.startswith(("http://", "https://")):
            h = _parse_host(s)
            if h and h not in out:
                out.append(h)
    return out


# Argument-name tokens whose values say where a call connects, for the metadata check only (EGRESS_HOST_TOKENS
# plus names of hosts and addresses, and of commands, whose every word may be a destination). The allowlist checks
# keep the narrower EGRESS_HOST_TOKENS. Identical in every engine.
METADATA_ARG_TOKENS = EGRESS_HOST_TOKENS | frozenset(
    {
        "target",
        "address",
        "addr",
        "ip",
        "hostname",
        "base",
        "proxy",
        "link",
        "href",
        "src",
        "origin",
        "remote",
        "upstream",
        "location",
        "site",
        "command",
        "cmd",
        "cmdline",
        "script",
        "shell",
        "exec",
        "args",
        "argv",
        "code",
    }
)
_WS = " \t\n\r\f\v"
_WORD_SEPS = frozenset(_WS + "\"'`,;|&(){}<>")


def metadata_in(name: str, value: str) -> str | None:
    """The first cloud-metadata or link-local destination in one argument, or None. Read word by word: every
    word of an argument named for a destination or a command, of a list or object (`[...]`, `{...}`), or of a
    value with no spaces. A word's destination follows its first `://` (any scheme), a leading `//`, or else its
    last `=`. Prose that mentions an address is not a destination. Identical in every engine (ASCII separators,
    so it is the same on code points, UTF-16 or bytes)."""
    t = value.strip(_WS)
    named = any(tok in METADATA_ARG_TOKENS for tok in name.lower().split("_"))
    if not (named or t.startswith(("[", "{")) or not any(c in _WS for c in t)):
        return None
    start = 0
    for i in range(len(value) + 1):
        if i < len(value) and value[i] not in _WORD_SEPS:
            continue
        word, start = value[start:i], i + 1
        j = word.find("://")
        rest = word[j + 3 :] if j >= 0 else word[2:] if word.startswith("//") else word.rsplit("=", 1)[-1]
        if "[" not in rest:
            rest = rest.rstrip("]")
        if rest and is_cloud_metadata(rest):
            return _host_key(rest)
    return None


def _egress_allowed(args: dict[str, Value], allowlist: set[str]) -> bool:
    """True iff the PRIMARY destination (_host_of) is allowlisted AND so is every other destination
    the request names. Strictly tighter than the primary check alone: no primary destination still
    fails closed, and an extra destination can only add a BLOCK, never remove one."""
    primary = _host_of(args)
    return primary is not None and primary in allowlist and all(h in allowlist for h in _egress_hosts(args))


PII_EGRESS_ACTIONS = ("allow", "step_up", "block")


def pii_egress_verdict(policy_map, classes) -> str:
    """The strictest action the policy sets for the personal-data classes present: "allow", "step_up" or "block".
    A class with no entry allows; an entry that isn't a known action blocks (fail closed). Identical in every engine."""
    worst = 0
    for c in classes:
        raw = (policy_map or {}).get(c)
        if raw is None:
            continue
        worst = max(worst, PII_EGRESS_ACTIONS.index(raw) if raw in PII_EGRESS_ACTIONS else 2)
    return PII_EGRESS_ACTIONS[worst]


def _secret_egress_allowed(action: str, args: dict[str, Value], allowlist: set[str]) -> bool:
    """May a secret leave on this call? A canonical egress action needs its primary destination and every
    other named destination allowlisted (_egress_allowed). Any other sink is egress only because it names
    destinations (_egress_hosts is non-empty), so each of those must be allowlisted. Identical in every engine."""
    if action in EGRESS_ACTIONS:
        return _egress_allowed(args, allowlist)
    hosts = _egress_hosts(args)
    return bool(hosts) and all(h in allowlist for h in hosts)


_CURRENCY_SIGNS = ("$", "\u20ac", "\u00a3", "\u00a5", "\u20b9")  # $ € £ ¥ ₹
# The currency a sign names. ¥ is the yen and the yuan (about 20x apart), so it names no currency on its own ("?").
_SIGN_CURRENCY = {"$": "USD", "\u20ac": "EUR", "\u00a3": "GBP", "\u20b9": "INR", "\u00a5": "?"}
_AMOUNT_MAX_LEN = 64


def _is_code(s: str) -> bool:
    return len(s) == 3 and all("A" <= c <= "Z" for c in s)


def _digits(s: str) -> bool:
    return s != "" and all("0" <= c <= "9" for c in s)


def read_amount(raw: Any) -> tuple[float | None, str]:
    """(amount, currency) read by parse_amount's rule. currency is the ISO code dropped from the text, else the
    currency a leading sign names ($ USD, \u20ac EUR, \u00a3 GBP, \u20b9 INR; \u00a5 is JPY or CNY, so "?"), else ""."""
    if isinstance(raw, bool):
        return None, ""
    if isinstance(raw, (Decimal, numbers.Real)):
        try:
            f = float(raw)
        except (OverflowError, ValueError, TypeError):  # 10**400 is too large for a float: not read (a person decides)
            return None, ""
        return (f if math.isfinite(f) and f >= 0 else None), ""
    if not isinstance(raw, str):
        return None, ""
    s = raw.strip(" \t\r\n")
    if not s or len(s) > _AMOUNT_MAX_LEN:
        return None, ""
    code = ""
    if len(s) >= 4 and _is_code(s[:3]):
        code, s = s[:3], s[3:]
        if s.startswith(" "):
            s = s[1:]
    elif len(s) >= 4 and _is_code(s[-3:]):
        code, s = s[-3:], s[:-3]
        if s.endswith(" "):
            s = s[:-1]
    sign = ""
    if s[:1] in _CURRENCY_SIGNS:
        sign, s = s[:1], s[1:]
    whole, dot, frac = s.partition(".")
    if dot and not _digits(frac):
        return None, ""
    if dot and len(frac) == 3 and "," not in whole:
        return None, ""
    if "," in whole:
        groups = whole.split(",")
        if not (1 <= len(groups[0]) <= 3 and _digits(groups[0])) or not all(
            len(g) == 3 and _digits(g) for g in groups[1:]
        ):
            return None, ""
        whole = "".join(groups)
    elif not _digits(whole):
        return None, ""
    return float(whole + ("." + frac if dot else "")), code or _SIGN_CURRENCY.get(sign, "")


def parse_amount(raw: Any) -> float | None:
    """A money amount, or None when it cannot be read (the caller then asks a person). One rule in every runtime:
    a non-negative finite number; or text that, after trimming whitespace, dropping at most one leading or
    trailing ISO 4217 code (one optional space) and at most one leading currency sign, is digits or thousands
    groups ("1,000,000"), with optional decimals. Signs, exponents, inf/NaN, booleans, words: None. So is a dot then
    exactly three digits without comma grouping ("10.500"), which locales read as either 10.5 or 10,500."""
    return read_amount(raw)[0]


def _name_tokens(name: str) -> list[str]:
    return str(name).lower().replace("-", "_").split("_")


def is_amount_arg(name: str, extra: Iterable[str] = ()) -> bool:
    """Named by the token "amount" ("amount", "payment_amount"), or listed in the policy's amount_args (exact)."""
    return "amount" in _name_tokens(name) or str(name).lower() in {str(e).lower() for e in extra}


def _mentions_amount(name: str, extra: Iterable[str] = ()) -> bool:
    """Wider than is_amount_arg: "totalAmount" and "amounts" count too. It only ever adds an amount to a call that
    already names one, so it can make the money rule stricter and never looser. A name that also says "currency" is
    not an amount ("amountCurrency")."""
    n = str(name).lower()
    return is_amount_arg(name, extra) or ("amount" in n and "currency" not in n)


def _not_an_amount(name: str, raw: Any, extra: Iterable[str] = ()) -> bool:
    """A name that only mentions an amount ("amountType", "amount_status"), with a value that can't be one: words with
    no digit, true, false or nothing. A name that ends in amount, or is in amount_args, is always read."""
    n = str(name).lower()
    if n.endswith(("amount", "amounts")) or n in {str(e).lower() for e in extra}:
        return False
    if isinstance(raw, str):
        return raw.isascii() and not any(c.isdigit() for c in raw)
    return raw is None or isinstance(raw, bool)


# How deep an amount is looked for inside lists, objects and JSON text. Deeper than this counts as an amount that can't
# be read, so a person decides.
_NESTED_MONEY_DEPTH = 32
_NESTED_MONEY_VALUES = 100_000  # values visited in one call, so a structure that contains itself ends
_WS = " \t\r\n"
_QUOTES = "\"'"
_JSON_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class _NestedMoney:
    """Every amount and currency below the top level of a money call (GHSA-g7p6-73hv-wv2c).

    Structured values are walked. Text with a [ or { in it is scanned from there for `name: value` pairs without
    parsing it, so a code block, quoted JSON, repeated names, a second document, single quotes and bare names are all
    seen: a tool may read text a strict parser refuses. Identical in every runtime (fuzz_golden.json)."""

    def __init__(self, extra: Iterable[str] = ()) -> None:
        self.extra = {str(e).lower() for e in extra}
        self.amounts: list[float] = []
        self.currencies: list[str] = []  # upper-cased; "?" when it can't be read
        self.unreadable = False
        self._left = _NESTED_MONEY_VALUES

    def total(self) -> float:
        return float(sum(sorted(self.amounts)))  # sorted: the same sum whatever order a runtime walks an object in

    def _amount(self, raw: Any) -> None:
        amt, cur = read_amount(raw)
        if amt is None:
            self.unreadable = True
            return
        self.amounts.append(amt)
        if cur:
            self.currencies.append(cur)

    def _pair(self, name: str, raw: Any) -> bool:
        """Record a named value. False: the name is neither an amount nor a currency."""
        if _mentions_amount(name, self.extra):
            if not _not_an_amount(name, raw, self.extra):
                self._amount(raw)
            elif "currency" in name.lower() and isinstance(raw, str):  # amount_currency
                self.currencies.append(raw.strip(_WS).upper())
            return True
        if "currency" in name.lower():
            self.currencies.append(raw.strip(_WS).upper() if isinstance(raw, str) else "?")
            return not isinstance(raw, (dict, list, tuple))
        return False

    def walk(self, v: Any, depth: int = 0) -> None:
        if isinstance(v, (bytes, bytearray)):
            v = bytes(v).decode("utf-8", "replace")
        if isinstance(v, str):
            start = _structure_at(v)
            if start is not None:
                if depth >= _NESTED_MONEY_DEPTH:
                    self.unreadable = True
                else:
                    self._scan(v[start:], depth + 1)
            return
        if v is None or isinstance(v, (bool, numbers.Number)):
            return
        if isinstance(v, Mapping):
            pairs: list[tuple[Any, Any]] = list(v.items())
        elif isinstance(v, tuple) and hasattr(v, "_fields"):  # a named tuple
            pairs = list(zip(v._fields, v, strict=False))
        elif isinstance(v, (list, tuple, set, frozenset)):
            pairs = [("", x) for x in v]
        else:
            pairs = _model_fields(v)
        self._left -= len(pairs)
        if pairs and (depth >= _NESTED_MONEY_DEPTH or self._left < 0):
            self.unreadable = True
            return
        for k, x in pairs:
            if self.unreadable:
                return
            if not self._pair(str(k), x):
                self.walk(x, depth + 1)

    def _scan(self, t: str, depth: int) -> None:
        i, n = 0, len(t)
        prev = (
            ""  # the last character that isn't whitespace: a quote opens first or after [ { ( , : = ("don't" has none)
        )
        while i < n and not self.unreadable:
            c = t[i]
            opens = c in _QUOTES and prev in "[{(,:="  # "" too: the first character
            quoted = _quoted(t, i) if opens else None
            if quoted is not None:
                word, i = quoted
            elif _is_name_char(c):
                j = i
                while j < n and _is_name_char(t[j]):
                    j += 1
                word, i = t[i:j], j
            else:
                if c not in _WS:
                    prev = c
                i += 1
                continue
            prev = "a"
            j = _skip_ws(t, i)
            if j >= n or t[j] != ":":
                if quoted is not None:
                    self.walk(word, depth)  # text that may hold more structure of its own
                continue
            i, prev = j + 1, ":"
            if not _mentions_amount(word, self.extra) and "currency" not in word.lower():
                continue
            i = _skip_ws(t, i)
            raw: str | None = None
            value = _quoted(t, i) if i < n and t[i] in _QUOTES else None
            if value is not None:
                raw, i = value
            elif i < n and t[i] not in "[{":
                j = i
                while j < n and t[j] not in ",]}" and t[j] not in _WS:
                    j += 1
                raw, i = t[i:j], j
            if raw is not None:
                prev = "a"
            self._pair(word, () if raw is None else raw)  # nothing, a list or an object: not a readable amount


def _structure_at(t: str) -> int | None:
    """Where the first list or object in a text starts, or the quote around it. None: the text has neither."""
    at = min((i for i in (t.find("["), t.find("{")) if i >= 0), default=None)
    if at is None:
        return None
    first = _skip_ws(t, 0)
    if t[first] in _QUOTES:
        return first
    j = at - 1
    while j >= 0 and t[j] in _WS:
        j -= 1
    return j if j >= 0 and t[j] in _QUOTES else at


def _is_name_char(c: str) -> bool:
    return c.isascii() and (c.isalnum() or c in "_$-")


def _skip_ws(t: str, i: int) -> int:
    while i < len(t) and t[i] in _WS:
        i += 1
    return i


def _model_fields(v: Any) -> list[tuple[Any, Any]]:
    """The fields of a dataclass, Pydantic model or attrs object. Any other object is not data (a client, a session):
    it isn't looked into."""
    cls = type(v)
    if is_dataclass(cls):
        names: Iterable[str] = cls.__dataclass_fields__
    elif hasattr(cls, "__attrs_attrs__"):
        names = [a.name for a in cls.__attrs_attrs__]
    else:
        fields = getattr(cls, "__pydantic_fields__", None) or getattr(cls, "__fields__", None)
        if not isinstance(fields, Mapping):
            return []
        names = [*fields, *(getattr(v, "__pydantic_extra__", None) or {})]
    return [(n, getattr(v, n)) for n in names if hasattr(v, n)]


def _quoted(t: str, i: int) -> tuple[str, int] | None:
    """The quoted text starting at t[i] and the index after it, JSON escapes decoded. None when it never ends."""
    q, n = t[i], len(t)
    i += 1
    out: list[str] = []
    while i < n and t[i] != q:
        if t[i] != "\\" or i + 1 >= n:
            out.append(t[i])
            i += 1
            continue
        e = t[i + 1]
        i += 2
        if e == "u" and i + 4 <= n and all(h in _HEX_DIGITS for h in t[i : i + 4]):
            cp = int(t[i : i + 4], 16)
            out.append("\ufffd" if 0xD800 <= cp < 0xE000 else chr(cp))
            i += 4
        else:
            out.append(_JSON_ESCAPES.get(e, e))
    return ("".join(out), i + 1) if i < n else None


def assess_money(args: dict[str, Value], policy: Policy) -> tuple[str, float, str]:
    """The money rule's reading of a call: ("ok", amount, "nested" when nested amounts decided it), or a reason to ask
    a person: ("none", 0, "") no amount argument, ("unreadable", 0, name) an amount it can't read and the argument it
    is in, or ("currency", 0, code) an amount or currency in a currency other than policy.threshold_currency (only
    when that is set).

    The amount is the larger of: the largest top-level amount, and the sum of every amount inside the call's lists,
    objects and JSON text (a batch is worth what its payments add up to). A call whose only amounts are nested is
    still "none", as before: nested amounts can make a call wait, never let one through."""
    want = str(policy.threshold_currency or "").strip(_WS).upper()
    largest = 0.0
    named = False
    nested = _NestedMoney(policy.amount_args)
    unreadable_in: str | None = None
    for k in sorted(args, key=str):
        raw = args[k].data if isinstance(args[k], Value) else args[k]
        direct = is_amount_arg(k, policy.amount_args)
        if direct or _mentions_amount(k):
            if not direct and _not_an_amount(k, raw):
                continue
            amt, cur = read_amount(raw)
            if amt is None:
                return "unreadable", 0.0, _shown_name(k)
            if want and cur and cur != want:
                return "currency", 0.0, cur
            largest = max(largest, amt)
            named = named or direct
        elif want and "currency" in str(k).lower():
            # A dedicated currency field is unambiguous, so its letters may be any case ("usd").
            cur = raw.strip(_WS).upper() if isinstance(raw, str) else ""
            if cur != want:
                return "currency", 0.0, cur if _is_code(cur) else "?"
        else:
            nested.walk(raw)
            if nested.unreadable and unreadable_in is None:
                unreadable_in = _shown_name(k)
    if not named:
        return "none", 0.0, ""
    if unreadable_in is not None:
        return "unreadable", 0.0, unreadable_in
    if want:
        for cur in sorted(nested.currencies):
            if cur != want:
                return "currency", 0.0, cur if _is_code(cur) else "?"
    total = nested.total()
    return ("ok", total, "nested") if total > largest else ("ok", largest, "")


def _shown_name(name: Any) -> str:
    """An argument's name for a reason, or "" when it isn't a plain name or could carry data (see arg_names_of)."""
    n = str(name)
    return n if ARG_NAME_RE.fullmatch(n) and not ARG_NAME_DATA_RE.search(n) else ""


def _amount_moved(args: dict, amount_args: Iterable[str] = ()) -> float | None:
    """The amount for amount_band: what the money rule compares, so an approver never sees a small `amount` that stands
    in for a large batch. None when any part can't be read. A call with no amount argument is reported only when it is
    above the built-in hold: replay must not read a smaller one as a call that would have run."""
    seen: list[float] = []
    named = False
    nested = _NestedMoney(amount_args)
    for k, v in args.items():
        raw = v.data if isinstance(v, Value) else v
        direct = is_amount_arg(k, amount_args)
        if direct or _mentions_amount(k):
            if not direct and _not_an_amount(k, raw):
                continue
            amt = _amount_of(args) if k == "amount" else None
            if amt is None:
                amt = read_amount(raw)[0]
            if amt is None or not math.isfinite(amt):
                return None
            seen.append(amt)
            named = named or direct
        else:
            nested.walk(raw)
    if nested.unreadable or not (seen or nested.amounts):
        return None
    moved = max([*seen, nested.total()])
    return moved if math.isfinite(moved) and (named or moved > TRANSFER_STEPUP_THRESHOLD) else None


def _amount_of(args: dict[str, Value]) -> float | None:
    if "amount" in args:
        v = args["amount"].data if isinstance(args["amount"], Value) else args["amount"]
        try:
            return float(v)
        except (TypeError, ValueError):
            return None
    return None
