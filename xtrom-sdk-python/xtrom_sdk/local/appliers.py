"""Real update appliers — the OS-level install step behind updater.Applier.

SECURITY-CRITICAL: by the time an applier runs, the bytes are ALREADY signature- + hash-verified by
updater.py; the applier's whole job is to install them WITHOUT ever leaving enforcement broken. The
safety state machine (same shape as the TS RuntimeSwapApplier):

    preflight(bytes)  → install the candidate in ISOLATION and import-test it. A broken artifact is
                        rejected here and NEVER touches the live environment.
    install(bytes)    → the real, minimal install (no network, no dependency resolution).
    selftest()        → re-import from the live environment; a failure triggers
    rollback()        → best-effort restore; and regardless, the hook LAUNCHER fails CLOSED (a broken
                        import exits 2 = block), so enforcement is never silently disabled.

The OS leaves (pip / subprocess) are injected so the ordering/guarantees are unit-tested offline. This
module is post-decision delivery machinery (like reporter/spool/shipper), never the enforcement verdict.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

# Import test the live hook must pass after an install, run in a FRESH interpreter (never this one, whose
# modules are already imported). Kept tiny: it proves the package loads and the hook entrypoint resolves.
_SELFTEST_CODE = "import xtrom_sdk, xtrom_sdk.local.hook  # noqa"


class PipApplier:
    """Installs a verified xtrom-sdk wheel into the interpreter the hook runs under (`sys.executable`),
    preflighting in isolation first so a bad wheel can't break the live environment. Returns True only
    on a confirmed-good install; any failure is fail-closed (False, live environment untouched or the
    launcher blocks). `runner` is injected (subprocess.run by default) so tests exercise the ordering."""

    def __init__(self, base: Path, python: str | None = None, runner=subprocess.run) -> None:
        self._base = Path(base)
        self._python = python or os.path.abspath(sys.executable)
        self._run = runner

    def apply(self, plan: dict, artifact: bytes) -> bool:
        work = self._base / "updates"
        try:
            work.mkdir(parents=True, exist_ok=True)
            work.chmod(0o700)
        except OSError:
            pass
        wheel = work / f"xtrom_sdk-{plan.get('version', 'new')}.whl"
        try:
            wheel.write_bytes(artifact)
            if not self._preflight(wheel):          # broken wheel rejected BEFORE touching the live env
                return False
            if not self._install(wheel):
                return False
            if not self._selftest():
                self._rollback(plan)
                return False
            return True
        except Exception:
            return False                            # never let an install error break the agent
        finally:
            _rm(wheel)

    # ── OS leaves (injected-testable) ──
    def _pip(self, *args: str) -> bool:
        try:
            r = self._run([self._python, "-m", "pip", *args], capture_output=True)
            return int(getattr(r, "returncode", 1)) == 0
        except Exception:
            return False

    def _import_test(self, extra_path: str | None = None) -> bool:
        env = {**os.environ}
        if extra_path:
            env["PYTHONPATH"] = extra_path + os.pathsep + env.get("PYTHONPATH", "")
        try:
            r = self._run([self._python, "-c", _SELFTEST_CODE], capture_output=True, env=env)
            return int(getattr(r, "returncode", 1)) == 0
        except Exception:
            return False

    def _preflight(self, wheel: Path) -> bool:
        """Install the candidate into a throwaway dir and import it there. No network (`--no-index`), no
        dependency churn (`--no-deps`). If it doesn't import in isolation, the live env is never touched."""
        tmp = self._base / "updates" / "preflight"
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            tmp.mkdir(parents=True, exist_ok=True)
            if not self._pip("install", "--no-deps", "--no-index", "--target", str(tmp), str(wheel)):
                return False
            return self._import_test(extra_path=str(tmp))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _install(self, wheel: Path) -> bool:
        # Minimal, offline, deps untouched: the artifact is self-contained and already verified.
        return self._pip("install", "--no-deps", "--no-index", "--upgrade", str(wheel))

    def _selftest(self) -> bool:
        return self._import_test()

    def _rollback(self, plan: dict) -> None:
        # pip can't cleanly downgrade without the prior wheel; preflight makes a bad live install very
        # unlikely, and the launcher fails CLOSED on a broken import (exit 2 = block) rather than open.
        # Leave a breadcrumb the operator/console can surface.
        try:
            (self._base / "updates" / "LAST_FAILED").write_text(str(plan.get("version") or ""))
        except OSError:
            pass


def _rm(p: Path) -> None:
    try:
        p.unlink()
    except OSError:
        pass
