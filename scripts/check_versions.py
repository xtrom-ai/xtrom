#!/usr/bin/env python3
"""Fail when a shipped package's code changes without its version changing.

Customers install the engine and SDKs from each deploy's package index; if new behaviour ships under an
old version number, pip won't upgrade it and nobody can tell which code they run (seen on alpha:
allowances, plans and recipient keys all shipped as xtrom-sdk 0.2.2 / xtrom-engine 0.1.0).

Usage: python3 scripts/check_versions.py <base-ref>     (CI passes the PR's base commit)
"""

from __future__ import annotations

import re
import subprocess
import sys

PACKAGES = [  # (name, code paths, file holding the version, version regex)
    ("xtrom-engine", ["xtrom-engine/xtrom/"], "xtrom-engine/pyproject.toml", r'^version = "([^"]+)"'),
    (
        "xtrom-sdk (python)",
        ["xtrom-sdk-python/xtrom_sdk/"],
        "xtrom-sdk-python/pyproject.toml",
        r'^version = "([^"]+)"',
    ),
    (
        "@xtrom-ai/sdk (ts)",
        ["xtrom-sdk-ts/src/"],
        "xtrom-sdk-ts/package.json",
        r'^\s*"version": "([^"]+)"',
    ),
]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def version_at(ref: str, path: str, rx: str) -> str | None:
    try:
        text = git("show", f"{ref}:{path}") if ref else open(path).read()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    m = re.search(rx, text, re.M)
    return m.group(1) if m else None


def main(base: str) -> int:
    changed = git("diff", "--name-only", f"{base}...HEAD").splitlines()
    bad = []
    for name, paths, vfile, rx in PACKAGES:
        touched = [f for f in changed if any(f.startswith(p) for p in paths) and "__pycache__" not in f]
        if not touched:
            continue
        before, after = version_at(base, vfile, rx), version_at("", vfile, rx)
        if before is not None and before == after:
            bad.append(f"{name}: code changed ({len(touched)} file(s), e.g. {touched[0]}) but version is still {after}")
    for line in bad:
        print("✗", line)
    if bad:
        print("Bump the version in the same PR so customers can tell (and pip can upgrade to) the new code.")
        return 1
    print("✓ every changed package has a new version")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "origin/main"))
