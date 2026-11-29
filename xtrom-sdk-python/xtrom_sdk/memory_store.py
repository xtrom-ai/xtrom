"""Where an agent's memory provenance lives between sessions (docs/design/MEMORY-PROVENANCE.md).

The rule itself is the engine's (xtrom.memory). This keeps its fingerprints in a private file per agent,
~/.xtrom/memory/<agent>.json (0600), so memory written in one session is judged correctly in the next.
Fingerprints only: no memory content is stored. Any other store (shared database, cache) can be passed
to Session(memory=...) instead, as long as it offers record_write / trust_of.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from xtrom.memory import MemoryProvenance

_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def default_path(identity: str) -> Path:
    name = _SAFE.sub("-", identity or "agent")[:80].strip(".-") or "agent"
    return Path.home() / ".xtrom" / "memory" / f"{name}.json"


class FileMemoryProvenance(MemoryProvenance):
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        try:
            entries = json.loads(self.path.read_text())
        except (OSError, ValueError):
            entries = {}
        super().__init__(entries if isinstance(entries, dict) else {})

    def record_write(self, value, tainted: bool) -> None:
        super().record_write(value, tainted)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            try:
                self.path.parent.chmod(0o700)
            except OSError:
                pass
            tmp = self.path.with_suffix(".tmp")
            tmp.unlink(missing_ok=True)     # created fresh below, owner-only from the first byte
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(self.entries()))
            tmp.replace(self.path)
        except OSError:
            pass    # in memory for this run; a later read fails safe to the policy default
