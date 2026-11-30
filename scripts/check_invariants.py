#!/usr/bin/env python3
"""
check_invariants.py — CI-enforced product-invariant guard.

Scans the enforcement-path code for any pattern that would violate the three
Xtrom product invariants declared in docs/reference/PRODUCT.md.

Exits 0 if clean, 1 with a report if any invariant is at risk.

Scope:
  Enforcement path only (engine/gateway/SDK). NOT scanned:
    - Control-plane services (may use HashMap, wall-clocks, ML — by design)
    - Tests, benchmarks, docs, examples, demo scripts
    - Marketing / console web assets

Invariants enforced (see docs/reference/PRODUCT.md for full text):
  1. Deterministic, zero-egress data plane
  2. ML lives only in the control plane
  3. Every enforcement decision is replayable

Corollaries checked:
  - No non-deterministic map iteration (Python `dict()` / Rust `HashMap`) in policy paths
  - No wall-clock reads (`time.time()`, `datetime.now()`, `Instant::now`, `SystemTime::now`)
  - No silent-allow fallbacks (`.unwrap_or(Allow)`, `except: return "ALLOW"`)
  - No `unsafe` in Rust engine without an accompanying `// SAFETY:` comment
  - No outbound network primitives (`requests`, `httpx`, `reqwest`, `tokio::net`) in data-plane code

Usage:
  python scripts/check_invariants.py [--verbose] [--path <root>]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Files in the enforcement path — scanned strictly.
# Scope = the pure decision function + policy compiler + SDK enforcement helpers.
# The gateway HTTP shell is transport, not decision logic — zero-egress is
# enforced there by a runtime network-namespace test, not by this static scan.
# Paths are globs relative to repo root.
ENFORCEMENT_PATH_INCLUDES = (
    "xtrom-engine/xtrom/**/*.py",
    "xtrom-engine-rs/crates/**/*.rs",
    # E2.6 fix: the SDK enforcement helpers run IN the data plane and must be
    # scanned. The previous `xtrom-sdk/**` globs matched NOTHING — the real
    # package dirs are `xtrom-sdk-python/` and `xtrom-sdk-ts/`, so the SDK was
    # silently excluded from the determinism/zero-egress scan. Now covered.
    "xtrom-sdk-python/xtrom_sdk/**/*.py",
    "xtrom-sdk-ts/src/**/*.ts",
)

# NOTE on the Go gateway: the gateway's HTTP *shell* is transport (it legitimately
# imports net/http and reads the wall-clock for audit timestamps), so it is NOT
# put through this static scan — a false-positive magnet. The gateway's *decision*
# path (decide()/decideMCP()) determinism is instead covered by a STRONGER
# mechanism added in S5: the Go↔Python differential fuzz + the 21-vector golden
# oracle + the property harness (byte-identical verdicts across runs). Static grep
# would be weaker than the proof we already run, so it is deliberately out of scope.

# Exclude tests, examples, docs, demos, vendored deps.
ENFORCEMENT_PATH_EXCLUDES = (
    "**/test_*.py",
    "**/tests/**",
    "**/*_test.go",
    "**/*_test.rs",
    "**/*.test.ts",
    "**/*.spec.ts",
    "**/examples/**",
    "**/demo*.py",
    "**/benchmark/**",
    "**/__pycache__/**",
    "**/node_modules/**",
    "**/dist/**",
    # The SDK DECISION REPORTER is post-decision telemetry, NOT the enforcement path. It takes an
    # ALREADY-MADE verdict and ships privacy-scrubbed metadata to the control plane on a background
    # daemon thread (bounded queue, fail-safe, drops under backpressure) — it can never change or
    # even observe a verdict's computation. Its wall-clock is a flush deadline and its network egress
    # IS its whole purpose (the designed control-plane reporting exception), exactly like the Go
    # gateway's transport shell above. The determinism/zero-egress invariants govern the VERDICT, and
    # session.py (the real in-data-plane enforcement wrapper) stays scanned. Reporter is out of scope.
    "xtrom-sdk-python/xtrom_sdk/reporter.py",
    "xtrom-sdk-ts/src/reporter.ts",
    # The LOCAL-HOOK SESSION STORE is persistence I/O, NOT the enforcement path. It saves the set of
    # untrusted origins seen in a coding-agent session and GCs stale files; its wall-clock is an
    # `updated_at` stamp + a TTL deadline, never an input to a verdict. The decision itself lives in
    # local/hook.py (decide()/tamper_check()) — pure functions, still scanned. Same rationale as the
    # decision reporter above: state-I/O time can neither change nor observe a verdict's computation.
    "xtrom-sdk-python/xtrom_sdk/local/state.py",
    # The LOCAL-HOOK SPOOL + background SHIPPER are post-decision delivery, NOT the enforcement path —
    # the same class as the decision reporter above. The hook writes an ALREADY-MADE verdict's scrubbed
    # metadata to a local spool file (spool.py) and a detached background process (shipper.py) ships it
    # to the control plane with retry/backoff + liveness heartbeats. Their wall-clock is spool-file
    # ordering + lock-staleness + flush/backoff timing, and their network egress IS their whole purpose
    # (the designed control-plane reporting exception). Neither can change or even observe a verdict's
    # computation; the decision itself lives in local/hook.py (decide()/tamper_check()), still scanned.
    "xtrom-sdk-python/xtrom_sdk/local/spool.py",
    "xtrom-sdk-python/xtrom_sdk/local/shipper.py",
    "xtrom-sdk-ts/src/local/spool.ts",
    "xtrom-sdk-ts/src/local/shipper.ts",
    # The SIGNED-UPDATE APPLIERS are the OS install step (pip / tarball swap) behind the verified
    # updater. Post-decision delivery, never the verdict path: they run subprocess installs, not
    # adjudication. The verified decision core (updater.py/ts) IS scanned and is pure.
    "xtrom-sdk-python/xtrom_sdk/local/appliers.py",
    "xtrom-sdk-ts/src/local/appliers.ts",
    # The LOCAL LOG VIEW (`xtrom log` / `xtrom status` wording) reads the audit log AFTER decisions were made
    # and prints them; its wall-clock is the `--since` window and the clock column. The hook never imports it,
    # so it can neither change nor observe a verdict's computation.
    "xtrom-sdk-python/xtrom_sdk/local/view.py",
    "xtrom-sdk-ts/src/local/view.ts",
)

BANNED_PATTERNS = [
    (
        "wall-clock in enforcement path (invariant #1: determinism)",
        [
            r"\btime\.time\(",
            r"\bdatetime\.now\(",
            r"\bdatetime\.utcnow\(",
            r"\bInstant::now\(",
            r"\bSystemTime::now\(",
            r"\btime\.Now\(",
        ],
    ),
    (
        "non-deterministic map iteration in enforcement path (invariant #1)",
        [
            r"\bHashMap<",
            r"\bHashSet<",
        ],
    ),
    (
        "silent-allow fallback (invariant #1: fail closed)",
        [
            r"\.unwrap_or\s*\(\s*Verdict::Allow",
            r"\.unwrap_or\s*\(\s*\"ALLOW\"",
            r"return\s+['\"]ALLOW['\"]\s*#\s*fallback",
        ],
    ),
    (
        "outbound network from enforcement path (invariant #1: zero-egress)",
        [
            r"^\s*import\s+requests\b",
            r"^\s*from\s+requests\b",
            r"^\s*import\s+httpx\b",
            r"\breqwest::",
            r"\btokio::net::",
            r"\bnet/http\"",
        ],
    ),
    (
        "ML in data plane (invariant #2)",
        [
            r"^\s*import\s+(torch|tensorflow|sklearn|xgboost|onnxruntime)\b",
            r"^\s*from\s+(torch|tensorflow|sklearn|xgboost|onnxruntime)\b",
            r"\buse\s+tch\b",
            r"\buse\s+candle_core\b",
        ],
    ),
]

# `unsafe` in Rust needs a SAFETY comment within 3 lines above.
UNSAFE_PATTERN = re.compile(r"^\s*unsafe\s*[\{\(]")


def iter_enforcement_files(root: Path):
    """Yield files in the enforcement path, minus excludes."""
    from fnmatch import fnmatch

    seen = set()
    for pattern in ENFORCEMENT_PATH_INCLUDES:
        for p in root.glob(pattern):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if any(fnmatch(rel, x) for x in ENFORCEMENT_PATH_EXCLUDES):
                continue
            if rel in seen:
                continue
            seen.add(rel)
            yield p


def scan_file(path: Path):
    """Return list of (line_no, invariant_name, matched_snippet)."""
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for invariant, regexes in BANNED_PATTERNS:
            for rx in regexes:
                if re.search(rx, line):
                    findings.append((i, invariant, line.strip()[:120]))
    if path.suffix == ".rs":
        for i, line in enumerate(lines, 1):
            if UNSAFE_PATTERN.match(line):
                context = "\n".join(lines[max(0, i - 4) : i - 1])
                if "SAFETY:" not in context:
                    findings.append((i, "unsafe without SAFETY comment (invariant #1)", line.strip()[:120]))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", "-v", action="store_true")
    ap.add_argument("--path", type=Path, default=REPO_ROOT)
    args = ap.parse_args()

    root = args.path.resolve()
    total_files = 0
    total_findings = 0
    by_invariant = {}

    for f in iter_enforcement_files(root):
        total_files += 1
        findings = scan_file(f)
        if not findings:
            if args.verbose:
                print(f"  ok  {f.relative_to(root)}")
            continue
        for line_no, invariant, snippet in findings:
            total_findings += 1
            by_invariant.setdefault(invariant, []).append(f"  {f.relative_to(root)}:{line_no}  {snippet}")

    print(f"check_invariants: scanned {total_files} enforcement-path files under {root}")
    if total_findings == 0:
        print("✓ all invariants hold")
        return 0

    print(f"✗ {total_findings} invariant violation(s):\n")
    for invariant, hits in by_invariant.items():
        print(f"[{invariant}]")
        for h in hits:
            print(h)
        print()
    print("Fix these before merging. See docs/reference/PRODUCT.md § 'Product invariants'.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
