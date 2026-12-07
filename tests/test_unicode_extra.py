"""Alternate-name metadata is rejected without trusting or reading its payload."""

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile
import zlib

import archive_path_audit
from archive_path_audit import audit


class UnicodeExtraTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "alternate-name.zip"

    @staticmethod
    def field(identifier, body):
        return struct.pack("<HH", identifier, len(body)) + body

    def unicode_field(self, alternate="../escape.txt", name="safe.txt", version=1, crc=None):
        if crc is None:
            crc = zlib.crc32(name.encode("ascii"))
        body = struct.pack("<BI", version, crc) + alternate.encode("utf-8")
        return self.field(0x7075, body)

    def make_zip(self, extra=b"", name="safe.txt"):
        info = zipfile.ZipInfo(name)
        info.extra = extra
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr(info, b"synthetic payload")

    def alternate_findings(self):
        return [finding for finding in audit(self.path)["findings"]
                if finding["code"] == "unicode_path_extra"]

    def cli(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(archive_path_audit.__file__).resolve().parents[1])
        return subprocess.run(
            [sys.executable, "-m", "archive_path_audit", str(self.path), "--format", "json"],
            cwd=self.root, env=env, capture_output=True, text=True,
        )

    def test_valid_crc_alternate_traversal_is_rejected(self):
        self.make_zip(self.unicode_field())
        report = audit(self.path)
        self.assertEqual(report["status"], "findings")
        findings = self.alternate_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["member"], 1)
        self.assertEqual(findings[0]["name"], "safe.txt")

    def test_benign_and_identical_alternate_names_are_also_rejected(self):
        for alternate in ("safe.txt", "other.txt", "café.txt"):
            with self.subTest(alternate=alternate):
                self.make_zip(self.unicode_field(alternate))
                self.assertEqual(len(self.alternate_findings()), 1)

    def test_invalid_or_unsupported_bodies_are_never_reported_clean(self):
        crc = zlib.crc32(b"safe.txt")
        bodies = (
            b"",
            b"\x01",
            struct.pack("<BI", 1, crc),
            struct.pack("<BI", 0, crc) + b"../escape.txt",
            struct.pack("<BI", 2, crc) + b"../escape.txt",
            struct.pack("<BI", 1, crc ^ 1) + b"../escape.txt",
            struct.pack("<BI", 1, crc) + b"\xff\xfe",
        )
        for body in bodies:
            with self.subTest(body=body):
                self.make_zip(self.field(0x7075, body))
                # Python versions differ in whether zipfile validates this
                # field. Either rejection is valid; successful parsing must
                # always produce exactly one alternate-name finding.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    try:
                        findings = self.alternate_findings()
                    except zipfile.BadZipFile:
                        pass
                    else:
                        self.assertEqual(len(findings), 1)
                result = self.cli()
                self.assertIn(result.returncode, (1, 2), result.stderr)
                report = json.loads(result.stdout)
                if result.returncode == 1:
                    self.assertEqual(report["status"], "findings")
                    findings = [finding for finding in report["findings"]
                                if finding["code"] == "unicode_path_extra"]
                    self.assertEqual(len(findings), 1)
                else:
                    self.assertEqual(report["status"], "error")
                self.assertNotIn("Traceback", result.stderr)

    def test_unicode_field_after_unrelated_record_is_found(self):
        extra = self.field(0xCAFE, b"unrelated metadata") + self.unicode_field()
        self.make_zip(extra)
        self.assertEqual(len(self.alternate_findings()), 1)

    def test_magic_bytes_inside_unrelated_record_do_not_match(self):
        self.make_zip(self.field(0xCAFE, b"prefix" + self.unicode_field() + b"suffix"))
        self.assertEqual(audit(self.path)["status"], "clean")

    def test_duplicate_unicode_fields_emit_one_finding(self):
        self.make_zip(self.unicode_field("first.txt") + self.unicode_field("../second.txt"))
        self.assertEqual(len(self.alternate_findings()), 1)

    def test_ordinary_utf8_name_without_extra_field_is_clean(self):
        self.make_zip(name="café.txt")
        with zipfile.ZipFile(self.path) as archive:
            self.assertTrue(archive.infolist()[0].flag_bits & 0x800)
        self.assertEqual(audit(self.path)["status"], "clean")

    def test_detection_never_opens_payload_or_modifies_archive(self):
        self.make_zip(self.unicode_field())
        before = self.path.read_bytes()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload opened")):
            findings = self.alternate_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_cli_fails_with_json_finding(self):
        self.make_zip(self.unicode_field())
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "findings")
        self.assertIn("unicode_path_extra", {finding["code"] for finding in report["findings"]})


if __name__ == "__main__":
    unittest.main()
