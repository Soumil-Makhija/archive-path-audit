"""Configured path budgets use original names, before lexical normalization."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import archive_path_audit
from archive_path_audit import Limits, audit


class PathLimitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "paths.zip"

    def make_zip(self, *names):
        with zipfile.ZipFile(self.path, "w") as archive:
            for name in names:
                info = zipfile.ZipInfo(name)
                # Preserve the original separators when running on Windows.
                info.filename = name
                info.orig_filename = name
                archive.writestr(info, b"" if name.endswith("/") else b"x")

    def codes(self, **limits):
        return {finding["code"] for finding in audit(self.path, Limits(**limits))["findings"]}

    def cli(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(archive_path_audit.__file__).resolve().parents[1])
        return subprocess.run(
            [sys.executable, "-m", "archive_path_audit", str(self.path), *args],
            cwd=self.root, env=env, capture_output=True, text=True,
        )

    def test_defaults_are_in_report(self):
        self.make_zip("docs/readme.txt")
        report = audit(self.path)
        self.assertEqual(report["status"], "clean")
        self.assertEqual(report["limits"]["max_path_bytes"], 4096)
        self.assertEqual(report["limits"]["max_component_bytes"], 255)
        self.assertEqual(report["limits"]["max_depth"], 128)

    def test_ascii_component_boundary_is_inclusive(self):
        self.make_zip("a" * 255)
        self.assertNotIn("component_size_limit", self.codes())
        self.make_zip("a" * 256)
        self.assertIn("component_size_limit", self.codes())

    def test_custom_path_and_component_boundaries(self):
        self.make_zip("dir/file")
        self.assertEqual(audit(self.path, Limits(max_path_bytes=8, max_component_bytes=4))["status"], "clean")
        self.assertIn("path_size_limit", self.codes(max_path_bytes=7))
        self.assertIn("component_size_limit", self.codes(max_component_bytes=3))

    def test_multibyte_component_counts_utf8_bytes(self):
        self.make_zip("éé")
        self.assertNotIn("component_size_limit", self.codes(max_component_bytes=4))
        self.assertIn("component_size_limit", self.codes(max_component_bytes=3))

    def test_multibyte_path_counts_utf8_bytes_and_separators(self):
        self.make_zip("é/é")
        self.assertNotIn("path_size_limit", self.codes(max_path_bytes=5))
        self.assertIn("path_size_limit", self.codes(max_path_bytes=4))

    def test_all_parent_components_are_checked(self):
        self.make_zip("oversized/file")
        self.assertIn("component_size_limit", self.codes(max_component_bytes=8))

    def test_path_bytes_are_measured_before_lexical_normalization(self):
        self.make_zip("a/../b")
        self.assertNotIn("path_size_limit", self.codes(max_path_bytes=6))
        self.assertIn("path_size_limit", self.codes(max_path_bytes=5))

    def test_directory_suffix_counts_only_toward_full_path_bytes(self):
        self.make_zip("abcd/")
        codes = self.codes(max_path_bytes=4, max_component_bytes=4, max_depth=1)
        self.assertIn("path_size_limit", codes)
        self.assertNotIn("component_size_limit", codes)
        self.assertNotIn("path_depth_limit", codes)

    def test_depth_boundary_is_inclusive(self):
        self.make_zip("a/b/c")
        self.assertNotIn("path_depth_limit", self.codes(max_depth=3))
        self.assertIn("path_depth_limit", self.codes(max_depth=2))

    def test_depth_ignores_empty_components(self):
        self.make_zip("a//b/")
        self.assertNotIn("path_depth_limit", self.codes(max_depth=2))
        self.assertIn("path_depth_limit", self.codes(max_depth=1))

    def test_depth_counts_dot_and_parent_components_before_normalization(self):
        self.make_zip("a/./../b")
        self.assertNotIn("path_depth_limit", self.codes(max_depth=4))
        self.assertIn("path_depth_limit", self.codes(max_depth=3))

    def test_backslashes_separate_components_for_budgets(self):
        self.make_zip("abc\\def")
        codes = self.codes(max_path_bytes=7, max_component_bytes=3, max_depth=2)
        self.assertNotIn("path_size_limit", codes)
        self.assertNotIn("component_size_limit", codes)
        self.assertNotIn("path_depth_limit", codes)
        self.assertIn("path_depth_limit", self.codes(max_depth=1))

    def test_each_budget_emits_one_finding_per_member(self):
        self.make_zip("long/long/long")
        report = audit(self.path, Limits(max_path_bytes=1, max_component_bytes=1, max_depth=1))
        for code in ("path_size_limit", "component_size_limit", "path_depth_limit"):
            with self.subTest(code=code):
                findings = [finding for finding in report["findings"] if finding["code"] == code]
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["member"], 1)
                self.assertEqual(findings[0]["name"], "long/long/long")

    def test_zero_is_a_real_limit_and_empty_archive_passes(self):
        options = dict(max_path_bytes=0, max_component_bytes=0, max_depth=0)
        self.make_zip()
        self.assertEqual(audit(self.path, Limits(**options))["status"], "clean")
        self.make_zip("a")
        self.assertTrue({"path_size_limit", "component_size_limit", "path_depth_limit"} <= self.codes(**options))

    def test_existing_positional_limits_keep_their_meaning(self):
        limits = Limits(1, 2, 3, 4)
        self.assertEqual((limits.max_members, limits.max_member_bytes, limits.max_total_bytes, limits.max_ratio), (1, 2, 3, 4))
        self.assertEqual((limits.max_path_bytes, limits.max_component_bytes, limits.max_depth), (4096, 255, 128))

    def test_api_rejects_invalid_path_limits(self):
        for option in ("max_path_bytes", "max_component_bytes", "max_depth"):
            for value in (True, -1, 1.5, "1"):
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    Limits(**{option: value})

    def test_cli_accepts_limits_and_reports_findings_as_json(self):
        self.make_zip("abc/def")
        for option, value, code in (
            ("--max-path-bytes", "6", "path_size_limit"),
            ("--max-component-bytes", "2", "component_size_limit"),
            ("--max-depth", "1", "path_depth_limit"),
        ):
            with self.subTest(option=option):
                result = self.cli(option, value, "--format", "json")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stderr, "")
                report = json.loads(result.stdout)
                self.assertIn(code, {finding["code"] for finding in report["findings"]})
                self.assertEqual(report["limits"][option[2:].replace("-", "_")], int(value))

    def test_cli_rejects_invalid_path_limits(self):
        self.make_zip("file")
        for option in ("--max-path-bytes", "--max-component-bytes", "--max-depth"):
            for value in ("-1", "1.5", "no"):
                with self.subTest(option=option, value=value):
                    result = self.cli(option, value)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("error:", result.stderr)

    def test_deep_path_is_rejected_without_opening_or_changing_payload(self):
        name = "/".join(["a"] * 1000)
        self.make_zip(name)
        before = self.path.read_bytes()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload opened")):
            report = audit(self.path)
        self.assertIn("path_depth_limit", {finding["code"] for finding in report["findings"]})
        self.assertEqual(report["summary"]["members"], 1)
        self.assertEqual(report["summary"]["declared_bytes"], 1)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_rejected_depth_preserves_other_checks_and_other_member_collisions(self):
        self.make_zip("a/../b/c", "Readme", "README")
        report = audit(self.path, Limits(max_depth=1))
        codes = {finding["code"] for finding in report["findings"]}
        self.assertTrue({"path_depth_limit", "parent_traversal", "portable_collision"} <= codes)
        self.assertEqual(report["summary"]["members"], 3)
        self.assertEqual(report["summary"]["declared_bytes"], 3)


if __name__ == "__main__":
    unittest.main()
