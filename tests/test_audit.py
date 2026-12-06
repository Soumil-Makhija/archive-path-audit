import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import archive_path_audit
from archive_path_audit import Limits, audit


class ZipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "sample.zip"

    def make_zip(self, members, compression=zipfile.ZIP_STORED):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.path, "w", compression=compression) as archive:
                for name, data in members:
                    if isinstance(name, str):
                        info = zipfile.ZipInfo(name)
                        # Windows ZipInfo normalizes backslashes on construction.
                        # Preserve deliberately malicious raw names on every OS.
                        info.filename = name
                        info.orig_filename = name
                        info.compress_type = compression
                    else:
                        info = name
                    archive.writestr(info, data)
        return self.path

    def codes(self, members, **limits):
        self.make_zip([(name, b"x") for name in members])
        return {f["code"] for f in audit(self.path, Limits(**limits))["findings"]}

    def patch_central(self, offset, fmt, value):
        data = bytearray(self.path.read_bytes())
        start = data.index(b"PK\x01\x02")
        struct.pack_into(fmt, data, start + offset, value)
        self.path.write_bytes(data)

    def cli(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(archive_path_audit.__file__).resolve().parents[1])
        return subprocess.run([sys.executable, "-m", "archive_path_audit", *map(str, args)],
                              cwd=self.root, env=env, capture_output=True, text=True)

    def test_clean_nested_archive_and_explicit_directories(self):
        self.make_zip([("docs/", b""), ("docs/readme.txt", b"hello"), ("empty.txt", b"")])
        report = audit(self.path)
        self.assertEqual(report["status"], "clean")
        self.assertEqual(report["summary"], {"members": 3, "declared_bytes": 5, "compressed_bytes": 5, "findings": 0})

    def test_empty_archive(self):
        self.make_zip([])
        self.assertEqual(audit(self.path, Limits(0, 0, 0, 0))["status"], "clean")

    def test_parent_traversal_on_both_platforms(self):
        for name in ("../escape", "a/../../escape", "..\\escape", "a\\../escape", "a/../b"):
            with self.subTest(name=name):
                self.assertIn("parent_traversal", self.codes([name]))

    def test_absolute_drive_relative_unc_and_device_paths(self):
        for name in ("/tmp/file", "C:/file", "C:file", "\\rooted", "\\\\server\\share", "\\\\?\\C:\\file"):
            with self.subTest(name=name):
                self.assertIn("absolute_path", self.codes([name]))

    def test_backslash_even_without_traversal(self):
        self.assertIn("backslash_path", self.codes(["a\\file.txt"]))

    def test_redundant_separators_and_dot_aliases(self):
        for name in ("./file", "a//file", "a/./file", "a/."):
            with self.subTest(name=name):
                self.assertIn("ambiguous_path", self.codes([name]))

    def test_root_or_dot_target(self):
        for name in ("/", ".", "./"):
            with self.subTest(name=name):
                self.assertIn("empty_target", self.codes([name]))

    def test_windows_reserved_components(self):
        for name in ("CON", "aux.txt", "dir/LPT1.log", "com¹.txt", "NUL .log"):
            with self.subTest(name=name):
                self.assertIn("reserved_name", self.codes([name]))

    def test_windows_invalid_characters_and_trailing_characters(self):
        for name in ('a:b', 'a?b', 'a*b', 'a<b', 'a>b', 'a|b', 'a"b'):
            with self.subTest(name=name):
                self.assertIn("windows_name", self.codes([name]))
        for name in ("name.", "dir /file", "name "):
            with self.subTest(name=name):
                self.assertIn("trailing_dot_space", self.codes([name]))

    def test_terminal_controls_and_unicode_format_characters(self):
        for name in ("a\nname", "a\x1bname", "a\u202ename"):
            with self.subTest(name=name):
                self.assertIn("control_character", self.codes([name]))

    def test_nul_is_checked_before_zipfile_truncation(self):
        self.make_zip([("badXname", b"x")])
        self.path.write_bytes(self.path.read_bytes().replace(b"badXname", b"bad\0name"))
        report = audit(self.path)
        finding = next(f for f in report["findings"] if f["code"] == "control_character")
        self.assertEqual(finding["name"], "bad\0name")

    def test_duplicate_member_indices_remain_distinguishable(self):
        self.make_zip([("file", b"a"), ("file", b"b")])
        finding = next(f for f in audit(self.path)["findings"] if f["code"] == "duplicate_path")
        self.assertEqual((finding["member"], finding["related_member"]), (2, 1))

    def test_separator_and_dot_normalized_collisions(self):
        for names in (("a/b", "a\\b"), ("file", "./file"), ("a/b", "a//b"), ("file", "a/../file")):
            with self.subTest(names=names):
                self.assertIn("duplicate_path", self.codes(names))

    def test_case_unicode_and_trailing_alias_collisions(self):
        for names in (("Readme", "README"), ("ß", "ss"), ("café", "cafe\u0301"), ("file", "file. ")):
            with self.subTest(names=names):
                self.assertIn("portable_collision", self.codes(names))

    def test_implicit_directory_case_alias(self):
        self.assertIn("portable_collision", self.codes(["Docs/a", "docs/b"]))

    def test_file_parent_conflict_in_either_order(self):
        for names in (("a", "a/b"), ("a/b", "a"), ("A", "a/b")):
            with self.subTest(names=names):
                self.assertIn("file_directory_conflict", self.codes(names))

    def test_file_directory_same_target_in_either_order(self):
        for names in (("a", "a/"), ("a/", "a"), ("A", "a/"), ("a/", "A")):
            with self.subTest(names=names):
                self.make_zip([(n, b"" if n.endswith("/") else b"x") for n in names])
                self.assertIn("file_directory_conflict", {f["code"] for f in audit(self.path)["findings"]})

    def test_unix_symlink_and_special_files(self):
        for kind, code in ((stat.S_IFLNK, "symlink"), (stat.S_IFIFO, "special_entry"),
                           (stat.S_IFSOCK, "special_entry"), (stat.S_IFCHR, "special_entry")):
            with self.subTest(kind=kind):
                info = zipfile.ZipInfo("entry")
                info.create_system = 3
                info.external_attr = (kind | 0o777) << 16
                self.make_zip([(info, b"../target")])
                self.assertIn(code, {f["code"] for f in audit(self.path)["findings"]})

    def test_directory_mode_requires_slash_and_empty_payload(self):
        info = zipfile.ZipInfo("directory")
        info.create_system = 3
        info.external_attr = (stat.S_IFDIR | 0o755) << 16
        self.make_zip([(info, b"x")])
        codes = {f["code"] for f in audit(self.path)["findings"]}
        self.assertTrue({"entry_type_mismatch", "directory_payload"} <= codes)

    def test_encryption_flag(self):
        self.make_zip([("file", b"x")])
        self.patch_central(8, "<H", 1)
        self.assertIn("encrypted_entry", {f["code"] for f in audit(self.path)["findings"]})

    def test_budgets_are_inclusive(self):
        self.make_zip([("one", b"12"), ("two", b"345")])
        self.assertEqual(audit(self.path, Limits(2, 3, 5, 1))["status"], "clean")
        codes = {f["code"] for f in audit(self.path, Limits(1, 2, 4, 0.9))["findings"]}
        self.assertTrue({"member_count_limit", "member_size_limit", "total_size_limit", "ratio_limit"} <= codes)

    def test_compressed_ratio_uses_real_archive_metadata(self):
        self.make_zip([("repeated.txt", b"a" * 20_000)], zipfile.ZIP_DEFLATED)
        self.assertIn("ratio_limit", {f["code"] for f in audit(self.path, Limits(max_ratio=10))["findings"]})
        self.assertNotIn("ratio_limit", {f["code"] for f in audit(self.path, Limits(max_ratio=20_000))["findings"]})

    def test_zero_compressed_nonempty_member_fails_ratio(self):
        self.make_zip([("file", b"x")])
        self.patch_central(20, "<I", 0)
        self.assertIn("ratio_limit", {f["code"] for f in audit(self.path)["findings"]})

    def test_zip64_ratio_boundary_avoids_float_rounding(self):
        size = 2**53 + 1
        info = zipfile.ZipInfo("large-declaration")
        info.file_size = size
        info.compress_size = size
        # Exercise ZIP64-sized central-directory declarations without allocating
        # or reading their claimed payloads. Real ZIP fixtures cover parsing.
        self.make_zip([])
        with patch.object(zipfile.ZipFile, "infolist", return_value=[info]):
            report = audit(self.path, Limits(max_member_bytes=size, max_total_bytes=size, max_ratio=1))
        self.assertEqual(report["status"], "clean")

    def test_never_opens_payload_or_changes_archive_or_creates_files(self):
        self.make_zip([("../escape", b"untrusted"), ("normal", b"ok")])
        before = hashlib.sha256(self.path.read_bytes()).digest()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload opened")):
            report = audit(self.path)
        self.assertEqual(report["status"], "findings")
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(), before)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_deterministic_serializable_reports(self):
        self.make_zip([("../x", b"a"), ("A", b"b"), ("a/file", b"c")])
        first = json.dumps(audit(self.path), sort_keys=True)
        self.assertEqual(first, json.dumps(audit(self.path), sort_keys=True))
        self.assertEqual(self.cli(self.path).stdout, self.cli(self.path).stdout)

    def test_cli_clean_findings_and_json(self):
        self.make_zip([("file", b"hello")])
        result = self.cli(self.path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 members, 5 declared bytes, 0 findings", result.stdout)
        self.assertEqual(self.cli(self.path, "--max-member-bytes", "4").returncode, 1)
        result = self.cli(self.path, "--max-total-bytes", "4", "--format", "json")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["findings"][0]["code"], "total_size_limit")
        self.assertEqual(result.stderr, "")

    def test_cli_errors_missing_malformed_and_truncated(self):
        for data in (None, b"not a ZIP", b"PK\x03\x04"):
            with self.subTest(data=data):
                if data is not None:
                    self.path.write_bytes(data)
                result = self.cli(self.path, "--format", "json")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["status"], "error")
                self.assertNotIn("Traceback", result.stderr)
        result = self.cli(self.path)
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)

    def test_cli_rejects_invalid_limits(self):
        for option, value in (("--max-members", "-1"), ("--max-member-bytes", "1.5"),
                              ("--max-total-bytes", "no"), ("--max-ratio", "nan"),
                              ("--max-ratio", "inf"), ("--max-ratio", "-1")):
            with self.subTest(option=option, value=value):
                result = self.cli(self.path, option, value)
                self.assertEqual(result.returncode, 2)
                self.assertIn("error:", result.stderr)

    def test_api_rejects_invalid_limits(self):
        for options in ({"max_members": True}, {"max_member_bytes": -1}, {"max_total_bytes": 1.5},
                        {"max_ratio": float("inf")}, {"max_ratio": "1"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                Limits(**options)

    def test_text_output_escapes_untrusted_names_and_archive_path(self):
        if os.name != "nt":
            self.path = self.root / "archive\n.zip"
        self.make_zip([("bad\n\x1bname", b"x")])
        result = self.cli(self.path)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("\x1b", result.stdout)
        self.assertIn('bad\\n\\u001bname', result.stdout)
        if os.name != "nt":
            self.assertIn('archive\\n.zip', result.stdout)

    def test_missing_archive_error_escapes_terminal_characters(self):
        result = self.cli(self.root / "missing\n\x1b.zip")
        self.assertEqual(result.returncode, 2)
        self.assertIn('missing\\n\\u001b.zip', result.stderr)
        self.assertNotIn("\x1b", result.stderr)


if __name__ == "__main__":
    unittest.main()
