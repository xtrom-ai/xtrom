#!/usr/bin/env python3
"""Print the Python SDK's runtime dependencies — base AND optional extras (not `dev`) — as a
requirements list for pip-audit, so a CVE in an opt-in extra such as `cryptography` (signed
self-update) fails the build like any other dependency. Read straight from pyproject.toml, so it
can't drift from what customers install.

    python3 sdk_audit_requirements.py > sdk-requirements.txt && pip-audit --strict -r sdk-requirements.txt
"""
from __future__ import annotations

import sys
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "xtrom-sdk-python" / "pyproject.toml"
LOCAL = {"xtrom-engine"}            # our own package, audited as source — not on PyPI


def requirements(pyproject: Path = PYPROJECT) -> list[str]:
    proj = tomllib.loads(pyproject.read_text())["project"]
    reqs = list(proj.get("dependencies") or [])
    for extra, deps in (proj.get("optional-dependencies") or {}).items():
        if extra != "dev":
            reqs += deps
    out = []
    for r in reqs:
        name = r.split(";")[0].strip()
        base = name.split("[")[0]
        for op in ("==", ">=", "<=", "~=", "!=", ">", "<", " "):
            base = base.split(op)[0]
        if base.strip().lower() not in LOCAL:
            out.append(name)
    return sorted(set(out))


if __name__ == "__main__":
    print("\n".join(requirements()))
    sys.exit(0)
