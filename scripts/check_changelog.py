#!/usr/bin/env python3
"""Fail when a pull request changes what users get without saying so in CHANGELOG.md.

A PR that touches shipped code (the engine, either SDK or the gateway) must change the [Unreleased] section of
CHANGELOG.md. Tests, docs and tooling don't count. A PR with nothing user-visible (a refactor, a test-only fix) is
labelled `no-changelog`; CI then sets XTROM_NO_CHANGELOG=1.

Usage: python3 scripts/check_changelog.py <base-ref>     (CI passes the PR's base commit)
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

CHANGELOG = "CHANGELOG.md"
SHIPPED = (  # what users install or run
    "xtrom-engine/xtrom/",
    "xtrom-engine-rs/crates/",
    "xtrom-sdk-python/xtrom_sdk/",
    "xtrom-sdk-ts/src/",
    "xtrom-gateway/",
    "xtrom-alias/pypi/",
)
_NOT_SHIPPED = re.compile(r"(^|/)(tests?|testdata|__pycache__)/|(^|/)test_[^/]*$|_test\.go$|\.test\.[jt]s$|\.md$")
_UNRELEASED = re.compile(r"^## \[Unreleased\][^\n]*\n(.*?)(?=^## \[|\Z)", re.M | re.S)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def shipped_changes(changed: list[str]) -> list[str]:
    return [f for f in changed if f.startswith(SHIPPED) and not _NOT_SHIPPED.search(f)]


def unreleased(text: str) -> str:
    m = _UNRELEASED.search(text)
    return m.group(1).strip() if m else ""


def unreleased_at(ref: str) -> str:
    try:
        return unreleased(git("show", f"{ref}:{CHANGELOG}") if ref else open(CHANGELOG, encoding="utf-8").read())
    except (subprocess.CalledProcessError, OSError):
        return ""


def main(base: str) -> int:
    if os.environ.get("XTROM_NO_CHANGELOG") == "1":
        print("✓ labelled no-changelog: nothing user-visible in this PR")
        return 0
    touched = shipped_changes(git("diff", "--name-only", f"{base}...HEAD").splitlines())
    if not touched:
        print("✓ no shipped code changed")
        return 0
    if unreleased_at(base) == unreleased_at(""):
        print(f"✗ {len(touched)} shipped file(s) changed (e.g. {touched[0]}) but {CHANGELOG} [Unreleased] did not.")
        print("Add what changed under ## [Unreleased] (Added / Changed / Fixed / Security / Removed),")
        print("or label the PR no-changelog if nothing user-visible changed.")
        return 1
    print("✓ [Unreleased] records this change")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "origin/main"))
