"""PipApplier safety state machine .

The real pip/subprocess calls are injected, so we assert the SAFETY ORDERING offline: a broken
artifact is rejected in preflight before the live env is touched; a failed self-test triggers rollback;
everything is fail-closed."""

import tempfile
from pathlib import Path
from types import SimpleNamespace

from xtrom_sdk.local.appliers import PipApplier  # noqa: E402


class FakeRunner:
    """Simulates subprocess.run for pip/import calls. `fail_on` = substrings of argv that should fail."""

    def __init__(self, fail_on=()):
        self.fail_on = list(fail_on)
        self.calls = []

    def __call__(self, argv, capture_output=False, env=None):
        self.calls.append(argv)
        joined = " ".join(argv)
        rc = 1 if any(tok in joined for tok in self.fail_on) else 0
        out = ENGINE_INSTALLED.encode() if "importlib.metadata" in joined else b""
        return SimpleNamespace(returncode=rc, stdout=out, stderr=b"")

    def ran(self, needle):
        return [c for c in self.calls if needle in " ".join(c)]


ENGINE_INSTALLED = "0.6.3"


def wheel_bytes(requires="xtrom-engine>=0.6.2"):
    """A minimal wheel: just the METADATA the applier reads for the engine requirement."""
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        lines = ["Metadata-Version: 2.1", "Name: xtrom-sdk", "Version: 0.4.0"]
        if requires:
            lines.append("Requires-Dist: " + requires)
        lines.append('Requires-Dist: cryptography>=42; extra == "update"')
        z.writestr("xtrom_sdk-0.4.0.dist-info/METADATA", "\n".join(lines) + "\n")
    return buf.getvalue()


W = wheel_bytes()


def _snap():
    return "SNAP"  # a snapshot exists: the applier may touch the live install


def _restore(_s):
    return True


def _plan():
    return {"mediator": "sdk-py", "version": "0.4.0", "url": "u", "sha256": "a" * 64}


def test_happy_path_preflights_then_installs_then_selftests():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner()  # nothing fails
        assert PipApplier(Path(d), python="py", runner=r, snapshot=_snap, restore=_restore).apply(_plan(), W) is True
        # order: preflight (install --target) + preflight import, THEN the live --upgrade install, THEN self-test
        assert r.ran("--target"), "preflight must install in isolation first"
        assert r.ran("--upgrade"), "live install must run after a good preflight"
        # the live --upgrade install happens only AFTER a --target preflight install
        first_target = next(i for i, c in enumerate(r.calls) if "--target" in " ".join(c))
        first_upgrade = next(i for i, c in enumerate(r.calls) if "--upgrade" in " ".join(c))
        assert first_target < first_upgrade


def test_broken_wheel_is_rejected_in_preflight_and_never_touches_the_live_env():
    with tempfile.TemporaryDirectory() as d:
        # preflight import fails (the staged copy doesn't import) → reject, no live install
        r = FakeRunner(fail_on=["xtrom_sdk.local.selftest"])  # the enforcement self-test command
        # distinguish preflight import (has PYTHONPATH) from live — both use the same -c; fail BOTH imports
        assert PipApplier(Path(d), python="py", runner=r, snapshot=_snap, restore=_restore).apply(_plan(), W) is False
        assert not r.ran("--upgrade"), "a wheel that fails preflight must NEVER reach the live --upgrade install"


def test_failed_live_install_is_fail_closed():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner(fail_on=["--upgrade"])  # preflight ok, live install fails
        assert PipApplier(Path(d), python="py", runner=r, snapshot=_snap, restore=_restore).apply(_plan(), W) is False


def test_failed_selftest_rolls_back_and_fails_closed():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)

        # Preflight import (with PYTHONPATH) passes, live self-test (no PYTHONPATH) fails. We fail the
        # import ONLY when it's the live one by making the runner fail the second import call.
        class Runner(FakeRunner):
            def __init__(self):
                super().__init__()
                self.imports = 0

            def __call__(self, argv, capture_output=False, env=None):
                self.calls.append(argv)
                joined = " ".join(argv)
                if "importlib.metadata" in joined:  # the installed-engine query
                    return SimpleNamespace(returncode=0, stdout=ENGINE_INSTALLED.encode(), stderr=b"")
                if "-c" in argv and "xtrom_sdk.local.selftest" in joined:
                    self.imports += 1
                    return SimpleNamespace(returncode=0 if self.imports == 1 else 1, stdout=b"", stderr=b"")
                return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        r = Runner()
        assert PipApplier(base, python="py", runner=r, snapshot=_snap, restore=_restore).apply(_plan(), W) is False
        assert (base / "updates" / "LAST_FAILED").exists(), "rollback leaves a breadcrumb for the console"
        assert (base / "updates" / "LAST_FAILED").read_text() == "0.4.0"


def test_apply_cleans_up_the_staged_wheel():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        PipApplier(base, python="py", runner=FakeRunner(), snapshot=_snap, restore=_restore).apply(_plan(), W)
        assert not list((base / "updates").glob("*.whl")), "the staged wheel is removed after apply"


class SelfTestRunner(FakeRunner):
    """Preflight self-test passes; the live one fails `live_failures` times (then passes)."""

    def __init__(self, live_failures=1):
        super().__init__()
        self.tests = 0
        self.live_failures = live_failures

    def __call__(self, argv, capture_output=False, env=None):
        self.calls.append(argv)
        if "importlib.metadata" in " ".join(argv):
            return SimpleNamespace(returncode=0, stdout=ENGINE_INSTALLED.encode(), stderr=b"")
        if "-c" in argv and "xtrom_sdk.local.selftest" in " ".join(argv):
            self.tests += 1
            failed = 1 < self.tests <= 1 + self.live_failures
            return SimpleNamespace(returncode=1 if failed else 0, stdout=b"", stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")


def test_the_self_test_proves_enforcement_not_just_import():
    from xtrom_sdk.local import appliers

    assert "xtrom_sdk.local.selftest" in appliers._SELFTEST_CODE


def test_failed_selftest_restores_the_previous_version_and_retests():
    with tempfile.TemporaryDirectory() as d:
        base, restored = Path(d), []
        r = SelfTestRunner(live_failures=1)
        a = PipApplier(
            base, python="py", runner=r, snapshot=lambda: "SNAP", restore=lambda s: restored.append(s) or True
        )
        assert a.apply(_plan(), W) is False
        assert restored == ["SNAP"], "the snapshot is put back"
        assert r.ran("uninstall -y xtrom-sdk"), "the failed version is removed before the restore"
        assert r.tests == 3, "preflight, live (failed), then re-test after the restore"
        assert not (base / "updates" / "ROLLBACK_FAILED").exists()


def test_a_failed_live_install_also_restores():
    with tempfile.TemporaryDirectory() as d:
        restored = []
        r = FakeRunner(fail_on=["--upgrade"])
        a = PipApplier(
            Path(d), python="py", runner=r, snapshot=lambda: "SNAP", restore=lambda s: restored.append(s) or True
        )
        assert a.apply(_plan(), W) is False
        assert restored == ["SNAP"]


def test_a_failed_restore_is_recorded_and_removes_the_package_so_the_hook_blocks():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        site = base / "site"
        (site / "xtrom_sdk").mkdir(parents=True)
        (site / "xtrom_sdk" / "__init__.py").write_text("RESTORED BUT NOT BLOCKING")
        snap = (base / "snap", site, ["xtrom_sdk/__init__.py"])
        r = SelfTestRunner(live_failures=5)
        a = PipApplier(base, python="py", runner=r, snapshot=lambda: snap, restore=lambda s: True)
        assert a.apply(_plan(), W) is False
        assert (base / "updates" / "ROLLBACK_FAILED").read_text() == "0.4.0"
        # Neither version passed its self-test: nothing is left that could run unchecked; the launcher blocks.
        assert not (site / "xtrom_sdk" / "__init__.py").exists()
        assert sum(1 for c in r.calls if "uninstall" in c) == 2


def test_without_a_way_back_the_live_install_is_never_touched():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner()
        a = PipApplier(Path(d), python="py", runner=r, snapshot=lambda: None, restore=_restore)
        assert a.apply(_plan(), W) is False
        assert r.ran("--target"), "preflight still ran"
        assert not r.ran("--upgrade") and not r.ran("uninstall"), "but the live env was left alone"


def test_no_snapshot_for_another_interpreter_and_restore_copies_files_back():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        assert PipApplier(base, python="/not/this/python")._snapshot_installed() is None
        site, snap = base / "site", base / "snap"
        (snap / "xtrom_sdk").mkdir(parents=True)
        (snap / "xtrom_sdk" / "__init__.py").write_text("OLD")
        (site / "xtrom_sdk").mkdir(parents=True)
        (site / "xtrom_sdk" / "__init__.py").write_text("NEW")
        assert PipApplier(base, python="py")._restore_installed((snap, site, ["xtrom_sdk/__init__.py"])) is True
        assert (site / "xtrom_sdk" / "__init__.py").read_text() == "OLD"


def test_a_candidate_needing_a_newer_engine_is_refused_before_anything_installs():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner()
        assert (
            PipApplier(Path(d), python="py", runner=r, snapshot=_snap, restore=_restore).apply(
                _plan(), wheel_bytes("xtrom-engine>=0.7.0")
            )
            is False
        )
        assert not r.ran("--target") and not r.ran("--upgrade"), "refused before preflight or install"

        # met, absent, and unreadable requirements
        def apply(artifact):
            return PipApplier(Path(d), python="py", runner=FakeRunner(), snapshot=_snap, restore=_restore).apply(
                _plan(), artifact
            )

        assert apply(wheel_bytes("xtrom-engine (>=0.6.2,<1)")) is True
        assert apply(wheel_bytes(None)) is True
        assert apply(b"not a wheel") is False


def test_version_specifiers_refuse_what_they_cant_read():
    from xtrom_sdk.local.appliers import satisfies

    assert satisfies("0.6.3", ">=0.6.2") and satisfies("0.6.3", ">=0.6.2,<1") and satisfies("0.6.3", "==0.6.3")
    assert not satisfies("0.6.1", ">=0.6.2") and not satisfies("1.0.0", ">=0.6.2,<1")
    assert not satisfies("0.6.3", "!=0.6.3")
    assert not satisfies("", ">=0.6.2"), "no engine installed"
    assert not satisfies("0.6.3", "~=0.6"), "an operator it doesn't know is refused, never guessed"
