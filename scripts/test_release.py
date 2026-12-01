"""The release tooling: next version, notes, changelog stamping and the detector pin (release.yml)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detector_pin as D  # noqa: E402
import release as R  # noqa: E402

LOG = """# Changelog

## [Unreleased]

### Security

- strict mode fixed

### Fixed

- a fix

## [0.20.0] - 2026-11-30

- first
"""


class Release(unittest.TestCase):
    def test_bump_follows_the_kinds_of_change(self):
        self.assertEqual(R.bump((0, 20, 0), "### Fixed\n- x"), "0.20.1")
        self.assertEqual(R.bump((0, 20, 0), "### Added\n- x"), "0.21.0")
        self.assertEqual(R.bump((0, 20, 0), "### Fixed\n- BREAKING: y"), "0.21.0")
        self.assertEqual(R.bump((1, 2, 3), "### Removed\n- x"), "2.0.0")
        self.assertEqual(R.bump((1, 2, 3), "### Changed\n- x"), "1.3.0")
        self.assertIsNone(R.bump((0, 20, 0), ""))

    def test_latest_tag_ignores_pre_releases_and_junk(self):
        self.assertEqual(R.latest_tag(["v0.20.0", "v0.3.0", "v0.21.0-rc.1", "x"]), (0, 20, 0))
        self.assertEqual(R.latest_tag([]), (0, 0, 0))

    def test_stamp_moves_unreleased_under_the_version(self):
        out = R.stamp(LOG, "0.20.1", "2026-12-01")
        self.assertIn("## [Unreleased]\n\n## [0.20.1] - 2026-12-01\n\n### Security", out)
        self.assertEqual(R.unreleased(out)[2], "")
        self.assertIn("## [0.20.0] - 2026-11-30", out)

    def test_notes_list_the_package_versions_then_the_entries(self):
        notes = R.notes(LOG, R.ROOT)
        self.assertTrue(notes.startswith("**Packages:** `xtrom-engine` "))
        self.assertIn("- strict mode fixed", notes)
        self.assertNotIn("first", notes)

    def test_the_repository_changelog_parses(self):
        R.unreleased(R.CHANGELOG.read_text())


class DetectorPin(unittest.TestCase):
    def test_newest_takes_the_highest_release_only(self):
        self.assertEqual(D.newest(["0.9.0", "0.21.0", "0.20.0", "latest", "sha-abc", "0.22.0-rc1"]), "0.21.0")
        self.assertIsNone(D.newest(["latest"]))

    def test_set_keeps_the_file_shape_and_refuses_junk(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "detector.json"
            p.write_text(
                json.dumps({"about": "x", "version": "0.20.0", "digest": "sha256:" + "a" * 64}, indent=2) + "\n"
            )
            old, D.PIN = D.PIN, p
            try:
                D.set_pin("0.21.0", "sha256:" + "b" * 64)
                self.assertEqual(D.current(), ("0.21.0", "sha256:" + "b" * 64))
                self.assertEqual(json.loads(p.read_text())["about"], "x")
                with self.assertRaises(SystemExit):
                    D.set_pin("latest", "sha256:" + "b" * 64)
                with self.assertRaises(SystemExit):
                    D.set_pin("0.21.0", "sha256:short")
            finally:
                D.PIN = old


if __name__ == "__main__":
    unittest.main()
