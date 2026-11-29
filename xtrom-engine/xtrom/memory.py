"""Memory provenance (docs/design/MEMORY-PROVENANCE.md, OWASP ASI06).

Taint tracking lives inside one session; agent memory outlives it. So memory keeps the provenance of what
was written, and recall restores it: what an agent stores is fingerprinted with whether it was clean or
tainted, and what it later recalls is labelled by those fingerprints. Pure and deterministic; every runtime
reproduces xtrom-engine/memory_golden.json. No I/O: callers decide where a MemoryProvenance lives.
"""
from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from typing import Any

from .core import DEFAULT_MEMORY_READ_ACTIONS, DEFAULT_MEMORY_WRITE_ACTIONS, Trust, Value  # noqa: F401 (re-exported)

MIN_CHUNK = 16                  # a piece shorter than this joins its neighbours
MAX_STRINGS = 512               # string leaves read from one value
_SPLIT_RX = re.compile(r"[\r\n]+|(?<=[.!?])\s+")
_WS_RX = re.compile(r"\s+")
_DEST_MARKS = ("://", "@", "/", "\\")
LONG_TOKEN = 64                # a no-space string this long is attributed (encoded payloads)


MAX_DEPTH = 16


class _Reader:
    """String leaves of a value (dict keys included, in sorted order), and whether all of it was read. Numbers,
    booleans and None carry no words. Objects are read by their fields (a LangChain Document, a dataclass, a
    pydantic model), bytes as UTF-8. Anything else, or anything past the bounds, leaves `complete` False:
    content Xtrom could not read is never vouched for."""

    def __init__(self) -> None:
        self.out: list[str] = []
        self.complete = True

    def leaf(self, s: str) -> None:
        if len(self.out) >= MAX_STRINGS:
            self.complete = False
        else:
            self.out.append(s)

    def walk(self, value: Any, depth: int = 0) -> None:
        if value is None or isinstance(value, (bool, int, float)):
            return
        if depth > MAX_DEPTH or len(self.out) >= MAX_STRINGS:
            self.complete = False
            return
        if isinstance(value, str):
            self.leaf(value)
        elif isinstance(value, (bytes, bytearray)):
            self.leaf(bytes(value).decode("utf-8", "replace"))
        elif isinstance(value, Value):
            self.walk(value.data, depth)
        elif isinstance(value, dict):
            for k in sorted(value, key=str):
                if isinstance(k, str):
                    self.leaf(k)
                self.walk(value[k], depth + 1)
        elif isinstance(value, (list, tuple)):
            for v in value:
                self.walk(v, depth + 1)
        elif isinstance(value, (set, frozenset)):
            for v in sorted(value, key=str):
                self.walk(v, depth + 1)
        else:
            try:
                fields = vars(value)
            except TypeError:
                self.complete = False       # no readable fields (a C object, __slots__ only)
                return
            self.walk(dict(fields), depth)


def _read(value: Any) -> _Reader:
    r = _Reader()
    r.walk(value)
    return r


def _is_text(leaf: str) -> bool:
    """Could carry an instruction or steer an action: has words, names a destination (URL, address, path),
    or is very long. The ids, scores and timestamps a memory backend adds to its results are not attributed,
    or every recall would read as unknown."""
    t = leaf.strip()
    if not t:
        return False
    return bool(_WS_RX.search(t)) or any(m in t for m in _DEST_MARKS) or len(t) >= LONG_TOKEN


def memory_chunks(value: Any) -> list[str]:
    """Normalised pieces of what was stored or recalled: every text leaf, split on lines and sentence ends,
    lowercased, whitespace collapsed. A piece shorter than MIN_CHUNK joins its neighbours instead of being
    dropped, so every word belongs to some chunk (an instruction split into short lines is still seen)."""
    return _chunks(_read(value).out)


def _chunks(leaves: list[str]) -> list[str]:
    out: list[str] = []
    for leaf in leaves:
        if not _is_text(leaf):
            continue
        pieces = [p for p in (_WS_RX.sub(" ", s).strip().lower() for s in _SPLIT_RX.split(leaf)) if p]
        mine: list[str] = []
        buf = ""
        for p in pieces:
            buf = p if not buf else buf + " " + p
            if len(buf) >= MIN_CHUNK:
                mine.append(buf)
                buf = ""
        if buf:
            if mine:
                mine[-1] = mine[-1] + " " + buf
            else:
                mine.append(buf)
        out.extend(mine)
    return out


def memory_fingerprints(value: Any) -> list[str]:
    """sha256 of each chunk, de-duplicated, in first-seen order."""
    return _fingerprints(memory_chunks(value))


def _fingerprints(chunks: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for c in chunks:
        seen.setdefault(hashlib.sha256(c.encode("utf-8", "surrogatepass")).hexdigest(), None)
    return list(seen)


def memory_read_trust(value: Any, clean: set[str], tainted: set[str], unknown: Trust = Trust.UNTRUSTED) -> Trust:
    """Trust of recalled content: untrusted if any part was written tainted; trusted if every part was
    written clean and all of it could be read; otherwise (never seen written through Xtrom, or not readable
    in full) the policy's `unknown`. Nothing to read at all → trusted."""
    r = _read(value)
    fps = _fingerprints(_chunks(r.out))
    if any(f in tainted for f in fps):
        return Trust.UNTRUSTED
    if not r.complete:
        return unknown
    if all(f in clean for f in fps):
        return Trust.TRUSTED
    return unknown


class MemoryProvenance:
    """Fingerprints of what an agent wrote to memory, clean or tainted. Bounded, oldest evicted first: an
    evicted fingerprint is unknown, which falls back to the policy default (untrusted unless set otherwise).
    Tainted wins: a chunk once written from a tainted session stays tainted even if later written clean."""

    MAX_FINGERPRINTS = 50_000

    def __init__(self, entries: dict[str, str] | None = None) -> None:
        self._fp: OrderedDict[str, str] = OrderedDict()
        for k, v in (entries or {}).items():
            if v in ("clean", "tainted") and isinstance(k, str) and len(k) == 64:
                self._fp[k] = v
        self._evict()

    def record_write(self, value: Any, tainted: bool) -> None:
        for f in memory_fingerprints(value):
            prev = self._fp.pop(f, None)
            self._fp[f] = "tainted" if tainted or prev == "tainted" else "clean"
        self._evict()

    def trust_of(self, value: Any, unknown: Trust = Trust.UNTRUSTED) -> Trust:
        clean = {f for f, s in self._fp.items() if s == "clean"}
        tainted = {f for f, s in self._fp.items() if s == "tainted"}
        return memory_read_trust(value, clean, tainted, unknown)

    def entries(self) -> dict[str, str]:
        return dict(self._fp)

    def _evict(self) -> None:
        while len(self._fp) > self.MAX_FINGERPRINTS:
            self._fp.popitem(last=False)
