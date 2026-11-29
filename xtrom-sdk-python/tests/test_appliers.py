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
        return SimpleNamespace(returncode=rc, stdout=b"", stderr=b"")

    def ran(self, needle):
        return [c for c in self.calls if needle in " ".join(c)]


def _plan():
    return {"mediator": "sdk-py", "version": "0.4.0", "url": "u", "sha256": "a" * 64}


def test_happy_path_preflights_then_installs_then_selftests():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner()                          # nothing fails
        assert PipApplier(Path(d), python="py", runner=r).apply(_plan(), b"wheelbytes") is True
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
        r = FakeRunner(fail_on=["-c import xtrom_sdk"])  # the import self-test command
        # distinguish preflight import (has PYTHONPATH) from live — both use the same -c; fail BOTH imports
        assert PipApplier(Path(d), python="py", runner=r).apply(_plan(), b"bad") is False
        assert not r.ran("--upgrade"), "a wheel that fails preflight must NEVER reach the live --upgrade install"


def test_failed_live_install_is_fail_closed():
    with tempfile.TemporaryDirectory() as d:
        r = FakeRunner(fail_on=["--upgrade"])     # preflight ok, live install fails
        assert PipApplier(Path(d), python="py", runner=r).apply(_plan(), b"w") is False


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
                if "-c" in argv and "import xtrom_sdk" in joined:
                    self.imports += 1
                    return SimpleNamespace(returncode=0 if self.imports == 1 else 1, stdout=b"", stderr=b"")
                return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        r = Runner()
        assert PipApplier(base, python="py", runner=r).apply(_plan(), b"w") is False
        assert (base / "updates" / "LAST_FAILED").exists(), "rollback leaves a breadcrumb for the console"
        assert (base / "updates" / "LAST_FAILED").read_text() == "0.4.0"


def test_apply_cleans_up_the_staged_wheel():
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        PipApplier(base, python="py", runner=FakeRunner()).apply(_plan(), b"w")
        assert not list((base / "updates").glob("*.whl")), "the staged wheel is removed after apply"
