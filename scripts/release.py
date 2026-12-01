#!/usr/bin/env python3
"""Cut a release from CHANGELOG.md (Keep a Changelog + Semantic Versioning); used by .github/workflows/release.yml.

Every PR records its user-visible change under `## [Unreleased]` (scripts/check_changelog.py) and bumps the version
of each package it changes (scripts/check_versions.py). A release turns [Unreleased] into the next repository
version vX.Y.Z; packages keep their own versions, listed in the notes.

The next version follows from the kinds of change listed:
  - before 1.0: anything Added, Changed, Deprecated, Removed or marked BREAKING -> minor; only Fixed or
    Security -> patch;
  - from 1.0: Removed or BREAKING -> major; Added, Changed or Deprecated -> minor; Fixed or Security -> patch.

Usage (from the repository root):
  python3 scripts/release.py next                 the next version, or nothing if there is nothing to release
  python3 scripts/release.py notes                the release notes: package versions, then the [Unreleased] body
  python3 scripts/release.py stamp <ver> <date>   move [Unreleased] into a [<ver>] - <date> section
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
_UNRELEASED = re.compile(r"^## \[Unreleased\][^\n]*\n", re.M)
_RELEASE_HEAD = re.compile(r"^## \[\d+\.\d+\.\d+", re.M)
_STABLE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_KIND = re.compile(r"^#{3,4} ([A-Za-z]+)", re.M)
FEATURE, FIX = {"added", "changed", "deprecated"}, {"fixed", "security"}


def unreleased(text: str) -> tuple[int, int, str]:
    """(start of the header, end of the section, body) of the [Unreleased] section."""
    m = _UNRELEASED.search(text)
    if not m:
        raise SystemExit("CHANGELOG.md has no '## [Unreleased]' section")
    nxt = _RELEASE_HEAD.search(text, m.end())
    end = nxt.start() if nxt else len(text)
    return m.start(), end, text[m.end() : end].strip("\n")


def latest_tag(tags: list[str]) -> tuple[int, int, int]:
    """The highest stable vX.Y.Z tag (pre-releases don't count)."""
    versions = [tuple(int(x) for x in m.groups()) for t in tags if (m := _STABLE_TAG.match(t.strip()))]
    return max(versions, default=(0, 0, 0))  # type: ignore[return-value]


def bump(last: tuple[int, int, int], body: str) -> str | None:
    kinds = {k.lower() for k in _KIND.findall(body)}
    breaking = "removed" in kinds or re.search(r"\bBREAKING\b", body) is not None
    feature, fix = bool(kinds & FEATURE), bool(kinds & FIX)
    if not (breaking or feature or fix):
        return None
    major, minor, patch = last
    if major == 0:
        major, minor, patch = (0, minor + 1, 0) if breaking or feature else (0, minor, patch + 1)
    elif breaking:
        major, minor, patch = major + 1, 0, 0
    elif feature:
        minor, patch = minor + 1, 0
    else:
        patch += 1
    return f"{major}.{minor}.{patch}"


def stamp(text: str, version: str, date: str) -> str:
    """A fresh empty [Unreleased] on top, and the released entries under their version."""
    start, _, _ = unreleased(text)
    header = _UNRELEASED.search(text)
    if header is None:  # unreleased() has already refused this
        raise SystemExit("CHANGELOG.md has no '## [Unreleased]' section")
    return text[:start] + f"## [Unreleased]\n\n## [{version}] - {date}\n" + text[header.end() :]


def package_versions(root: Path = ROOT) -> dict[str, str]:
    def toml_version(p: str) -> str:
        m = re.search(r'^version = "([^"]+)"', (root / p).read_text(), re.M)
        return m.group(1) if m else "?"

    return {
        "xtrom-engine": toml_version("xtrom-engine/pyproject.toml"),
        "xtrom-sdk": toml_version("xtrom-sdk-python/pyproject.toml"),
        "xtrom": toml_version("xtrom-alias/pypi/pyproject.toml"),
        "@xtrom-ai/sdk": json.loads((root / "xtrom-sdk-ts/package.json").read_text())["version"],
        "detector": json.loads((root / "xtrom-gateway/deploy/detector.json").read_text())["version"],
    }


def notes(text: str, root: Path = ROOT) -> str:
    v = package_versions(root)
    head = (
        f"**Packages:** `xtrom-engine` {v['xtrom-engine']}, `xtrom-sdk` {v['xtrom-sdk']} and `xtrom` {v['xtrom']} "
        f"(PyPI), `@xtrom-ai/sdk` {v['@xtrom-ai/sdk']} (npm); the gateway image and Helm chart carry this release's "
        f"version, with ML detector {v['detector']}. Verify them: SUPPLY-CHAIN.md."
    )
    return head + "\n\n" + unreleased(text)[2] + "\n"


def _tags() -> list[str]:
    return subprocess.run(["git", "tag", "--list", "v*"], check=True, capture_output=True, text=True).stdout.split()


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    text = CHANGELOG.read_text(encoding="utf-8")
    if cmd == "next":
        nxt = bump(latest_tag(_tags()), unreleased(text)[2])
        if nxt:
            print(nxt)
        return 0
    if cmd == "notes":
        print(notes(text), end="")
        return 0
    if cmd == "stamp" and len(argv) == 4:
        if not re.fullmatch(r"\d+\.\d+\.\d+", argv[2]) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", argv[3]):
            raise SystemExit("usage: release.py stamp <X.Y.Z> <YYYY-MM-DD>")
        CHANGELOG.write_text(stamp(text, argv[2], argv[3]), encoding="utf-8")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
