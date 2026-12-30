"""Random-looking keys inside commands and code.

The engine's own check judges a value, such as one field of a request. A shell command or a script is mostly code,
search patterns and file paths, and judged as values nearly all of it looks random. Here each unbroken run of key
characters is judged by itself, by how often it switches between lower case, upper case and digits: random text does
so every second or third character, names and paths rarely. Known key formats and `password=…` are matched before this.
Identical in the TypeScript SDK (src/key-like.ts) and the gateway; shared vectors in command_golden.json.
"""

from __future__ import annotations

import math
import re

_RUN_RE = re.compile(r"[A-Za-z0-9+/_=.~-]{16,}")
_PIECE_RE = re.compile(r"[A-Za-z0-9+/]{16,}")
# A value introduced as a credential, whatever it is made of.
_LABELLED_RE = re.compile(
    r"(?:bearer|basic|authorization|api[_-]?key|access[_-]?key|auth[_-]?key|x-[a-z-]{0,20}key)[\"'\\:=, \t]{1,8}"
    r"(?=[A-Za-z_.~+/=-]{0,64}[0-9])[A-Za-z0-9_.~+/=-]{16,}",
    re.I | re.A,
)
_HEX_RE = re.compile(r"[0-9a-f-]+|[0-9A-F-]+")


def _kind(c: str) -> int:
    return 0 if "a" <= c <= "z" else 1 if "A" <= c <= "Z" else 2 if "0" <= c <= "9" else 3


def _random(piece: str) -> bool:
    kinds = [_kind(c) for c in piece if _kind(c) < 3]
    n = len(kinds)
    if n < 16 or _HEX_RE.fullmatch(piece):  # commit ids and UUIDs are everywhere in a developer's commands
        return False
    present = set(kinds)
    if 2 not in present and len(present) < 2:
        return False
    switches = sum(a != b for a, b in zip(kinds, kinds[1:], strict=False)) / (n - 1)
    counts = {c: piece.count(c) for c in set(piece)}
    bits = -sum(k / len(piece) * math.log2(k / len(piece)) for k in counts.values())
    least = 0.3 if len(present) == 3 else 0.42 if 2 not in present else 0.25 if n >= 20 else 0.36
    return switches >= least and bits > 3.4


def key_like(text: str) -> bool:
    """Whether any run of characters in the text looks like a randomly generated key."""
    if _LABELLED_RE.search(text):
        return True
    for run in _RUN_RE.findall(text):
        if any(_random(p) for p in _PIECE_RE.findall(run)) or _random(re.sub(r"[_.~=-]", "", run)):
            return True
    return False
