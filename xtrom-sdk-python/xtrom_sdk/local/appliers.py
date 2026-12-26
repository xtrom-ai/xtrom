"""Real update appliers — the OS-level install step behind updater.Applier.

SECURITY-CRITICAL: by the time an applier runs, the bytes are ALREADY signature- + hash-verified by
updater.py; the applier's whole job is to install them WITHOUT ever leaving enforcement broken. The
safety state machine (same shape as the TS RuntimeSwapApplier):

    preflight(bytes)  → install the candidate in ISOLATION and run the enforcement self-test against it
                        (selftest.py: the canonical tainted exfiltration must be DENIED). A broken or
                        non-enforcing artifact is rejected here and NEVER touches the live environment.
    snapshot()        → copy the installed version's files aside, so there is something to go back to.
    install(bytes)    → the real, minimal install (no network, no dependency resolution).
    selftest()        → the same enforcement self-test in the live environment; a failure triggers
    rollback()        → uninstall the new version and put the snapshot back, then re-test. If even that
                        fails, the hook LAUNCHER fails CLOSED (a broken import exits 2 = block), so
                        enforcement is never silently disabled.

The OS leaves (pip / subprocess) are injected so the ordering/guarantees are unit-tested offline. This
module is post-decision delivery machinery (like reporter/spool/shipper), never the enforcement verdict.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

# The test a candidate must pass, run in a FRESH interpreter (never this one, whose modules are already
# imported): the package loads AND the hook still blocks the canonical attack (selftest.py), so a release
# that imports cleanly but no longer enforces is refused.
_SELFTEST_CODE = "import sys; from xtrom_sdk.local.selftest import main; sys.exit(main())"


class PipApplier:
    """Installs a verified xtrom-sdk wheel into the interpreter the hook runs under (`sys.executable`),
    preflighting in isolation first so a bad wheel can't break the live environment. Returns True only
    on a confirmed-good install; any failure is fail-closed (False, live environment untouched or the
    launcher blocks). `runner` is injected (subprocess.run by default) so tests exercise the ordering."""

    def __init__(
        self, base: Path, python: str | None = None, runner=subprocess.run, snapshot=None, restore=None
    ) -> None:
        self._base = Path(base)
        self._python = python or os.path.abspath(sys.executable)
        self._run = runner
        self._snapshot = snapshot or self._snapshot_installed
        self._restore = restore or self._restore_installed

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
            if not self._preflight(wheel):  # broken wheel rejected BEFORE touching the live env
                return False
            snap = self._snapshot()  # what to go back to
            if snap is None:
                return False  # can't put the working version back, so the live install is never touched
            if not self._install(wheel):
                self._rollback(plan, snap)
                return False
            if not self._selftest():
                self._rollback(plan, snap)
                return False
            return True
        except Exception:
            return False  # never let an install error break the agent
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
        """Install the candidate into a throwaway dir and self-test it there. No network (`--no-index`), no
        dependency churn (`--no-deps`). If it fails in isolation, the live env is never touched. A candidate
        needing a newer xtrom-engine than the one installed is refused first: only the SDK is delivered, so
        it would otherwise run against an engine it wasn't built for."""
        if not self._engine_ok(wheel):
            return False
        tmp = self._base / "updates" / "preflight"
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            tmp.mkdir(parents=True, exist_ok=True)
            if not self._pip("install", "--no-deps", "--no-index", "--target", str(tmp), str(wheel)):
                return False
            return self._import_test(extra_path=str(tmp))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _engine_ok(self, wheel: Path) -> bool:
        req = engine_requirement(wheel)
        if req is None:
            return False  # unreadable metadata: refuse rather than guess
        if not req:
            return True  # no engine requirement
        return satisfies(self._installed_engine(), req)

    def _installed_engine(self) -> str:
        """The xtrom-engine version in the target interpreter ("" if none or unreadable)."""
        code = "import importlib.metadata as m; print(m.version('xtrom-engine'))"
        try:
            r = self._run([self._python, "-c", code], capture_output=True)
            if int(getattr(r, "returncode", 1)) != 0:
                return ""
            out = getattr(r, "stdout", b"") or b""
            return (out.decode() if isinstance(out, bytes) else str(out)).strip()
        except Exception:
            return ""

    def _install(self, wheel: Path) -> bool:
        # Minimal, offline, deps untouched: the artifact is self-contained and already verified.
        return self._pip("install", "--no-deps", "--no-index", "--upgrade", str(wheel))

    def _selftest(self) -> bool:
        return self._import_test()

    def _rollback(self, plan: dict, snap) -> None:
        """Put the previous version back: uninstall whatever the failed install left, restore the snapshot,
        and re-run the self-test. If the restored version doesn't pass either, remove the package: the
        launcher turns a missing runtime into exit 2 (block), so the hook fails CLOSED rather than run a
        version that may let calls through. Leaves a breadcrumb either way."""
        try:
            (self._base / "updates" / "LAST_FAILED").write_text(str(plan.get("version") or ""))
        except OSError:
            pass
        self._pip("uninstall", "-y", "xtrom-sdk")
        if self._restore(snap) and self._selftest():
            return
        try:
            (self._base / "updates" / "ROLLBACK_FAILED").write_text(str(plan.get("version") or ""))
        except OSError:
            pass
        self._disable(snap)

    def _disable(self, snap) -> None:
        """Remove xtrom-sdk outright (pip, then the snapshot's own file list, in case pip can't see it)."""
        self._pip("uninstall", "-y", "xtrom-sdk")
        try:
            _, root, kept = snap
            for rel in kept:
                (Path(root) / rel).unlink(missing_ok=True)
        except Exception:  # noqa: S110 — pip already ran; this is the second, belt-and-braces removal
            pass

    # ── snapshot / restore of the installed distribution (only for the interpreter running this code) ──
    def _snapshot_installed(self):
        """Copy the installed xtrom-sdk's files (package + dist-info, inside its site dir) aside. Only when
        the target interpreter is this one, so the metadata read here describes what pip will replace.
        Returns (snapshot_dir, site_root, [relative paths]) or None."""
        if os.path.abspath(sys.executable) != self._python:
            return None
        try:
            from importlib import metadata

            dist = metadata.distribution("xtrom-sdk")
            root = Path(str(dist.locate_file(""))).resolve()
            snap = self._base / "updates" / "previous"
            shutil.rmtree(snap, ignore_errors=True)
            kept = []
            for f in dist.files or []:
                rel = Path(str(f))
                if rel.is_absolute() or ".." in rel.parts:
                    continue  # console scripts outside the site dir: the hook runs as `python -m`, not via them
                src = root / rel
                if not src.is_file():
                    continue
                dst = snap / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                kept.append(str(rel))
            return (snap, root, kept) if kept else None
        except Exception:
            return None

    def _restore_installed(self, snap) -> bool:
        try:
            src_dir, root, kept = snap
            for rel in kept:
                dst = Path(root) / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(Path(src_dir) / rel, dst)
            return True
        except Exception:
            return False


def engine_requirement(wheel: Path) -> str | None:
    """The candidate wheel's xtrom-engine version specifier (e.g. ">=0.6.2"), "" when it has none, None when
    its metadata can't be read. Read from the wheel's own METADATA, which the signed hash already covers."""
    import zipfile

    try:
        with zipfile.ZipFile(wheel) as z:
            meta = next((n for n in z.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1), None)
            if meta is None:
                return None
            text = z.read(meta).decode("utf-8", "replace")
    except Exception:
        return None
    for line in text.splitlines():
        if not line.lower().startswith("requires-dist:"):
            continue
        spec = line.split(":", 1)[1].strip()
        if ";" in spec:
            continue  # an extra's or a platform's dependency, not the core one
        name = spec
        for i, ch in enumerate(spec):
            if ch in "<>=!~ (":
                name, spec = spec[:i], spec[i:]
                break
        else:
            spec = ""
        if name.strip().lower().replace("_", "-") == "xtrom-engine":
            return spec.strip().strip("()").replace(" ", "")
    return ""


def satisfies(version: str, spec: str) -> bool:
    """Whether `version` meets a comma-separated specifier using >=, >, <=, <, == or != (the forms xtrom-sdk
    uses). Anything else, or no version, is False: refuse rather than guess."""
    from .updater import version_tuple

    if not version:
        return False
    have = version_tuple(version)
    for clause in filter(None, spec.split(",")):
        for op in (">=", "<=", "==", "!=", ">", "<"):
            if clause.startswith(op):
                want = version_tuple(clause[len(op) :])
                ok = {
                    ">=": have >= want,
                    "<=": have <= want,
                    "==": have == want,
                    "!=": have != want,
                    ">": have > want,
                    "<": have < want,
                }[op]
                if not ok:
                    return False
                break
        else:
            return False
    return True


def _rm(p: Path) -> None:
    try:
        p.unlink()
    except OSError:
        pass
