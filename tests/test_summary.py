"""Aggregate scan reports for operators and automated checks."""
import gzip
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from sarab import __version__
from sarab.__main__ import main
from tests.test_config import forget

IMAGE = "billing-private\u202efdp.exe"
ONE = json.dumps({"Image": IMAGE}) + "\n"
TWO = json.dumps({"Image": IMAGE, "TargetFilename": IMAGE}) + "\n"
CLEAN = json.dumps({"message": "routine event"}) + "\n"


class SummaryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def file(self, name, body):
        path = self.root / name
        path.write_text(body, encoding="utf-8")
        return path

    def scan(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["scan", *map(str, args)])
        return code, out.getvalue(), err.getvalue()

    def summary(self, expected, *args):
        code, out, err = self.scan("--format", "summary", *args)
        self.assertEqual(code, expected, err)
        data = json.loads(out)
        self.assertEqual(data["exit_code"], code)
        self.assertEqual(data["findings"], sum(data["by_severity"].values()))
        self.assertEqual(data["inputs"], data["complete_inputs"] + len(data["partial_inputs"])
                         + len(data["unreadable_inputs"]))
        return data

    def test_multiple_findings_per_record_and_multiple_files(self):
        first = self.file("private-a.jsonl", TWO * 3)
        second = self.file("private-b.jsonl", ONE + CLEAN)
        with mock.patch("sarab.scan.files", side_effect=AssertionError("summary should not retain file details")):
            data = self.summary(1, first, second, "--limit", "1", "--min-records", "5", "--fail-on", "high",
                                "--jobs", "1")
        self.assertEqual(data, {
            "schema_version": "1.0", "sarab_version": __version__, "exit_code": 1,
            "inputs": 2, "complete_inputs": 2, "partial_inputs": [], "unreadable_inputs": [],
            "records_checked": 5, "min_records": 5, "minimum_met": True, "flagged_records": 4,
            "findings": 7, "by_severity": {"high": 7, "medium": 0, "low": 0}, "allowed_findings": 0,
            "fail_on": "high", "threshold_hit": True,
        })

    def test_validation_batch_matches_detailed_findings_and_standard_input(self):
        sample = Path(__file__).resolve().parents[1] / "integrations" / "validation" / "events.jsonl"
        report = self.summary(0, sample, "--min-records", "20")
        self.assertEqual(report["records_checked"], 20)
        self.assertEqual(report["flagged_records"], 14)
        self.assertFalse(report["threshold_hit"])
        code, out, err = self.scan(sample, "--format", "json")
        self.assertEqual(code, 0, err)
        findings = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(report["findings"], len(findings))
        for severity, expected in report["by_severity"].items():
            self.assertEqual(sum(f["severity"] == severity for f in findings), expected)
        with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(sample.read_bytes()), encoding="utf-8")):
            self.assertEqual(self.summary(0, "-", "--min-records", "20"), report)

    def test_input_errors_take_precedence_over_threshold(self):
        clean = self.file("first.jsonl", CLEAN)
        broken = self.root / "confidential.log.gz"
        broken.write_bytes(gzip.compress((ONE + CLEAN * 3000).encode())[:-4])
        data = self.summary(2, clean, self.root / "private-missing.log", broken, "--fail-on", "low", "--jobs", "1")
        self.assertEqual(data["unreadable_inputs"], [2])
        self.assertEqual(data["partial_inputs"], [3])
        self.assertEqual(data["complete_inputs"], 1)
        self.assertGreaterEqual(data["records_checked"], 2)
        self.assertEqual(data["flagged_records"], 1)
        self.assertTrue(data["threshold_hit"])
        for value in ("private", "confidential", "billing", "gzip", self.root.name):
            self.assertNotIn(value, json.dumps(data))

    def test_empty_folder_and_empty_file_are_distinct(self):
        empty = self.summary(2, self.root)
        self.assertEqual(empty["inputs"], 0)
        self.assertEqual(empty["records_checked"], 0)
        log = self.file("empty.log", "")
        data = self.summary(0, log)
        self.assertEqual(data["complete_inputs"], 1)
        self.assertEqual(data["records_checked"], 0)
        self.assertTrue(data["minimum_met"])
        data = self.summary(2, log, "--min-records", "1")
        self.assertFalse(data["minimum_met"])
        self.assertFalse(data["threshold_hit"])

    def test_unreadable_files_do_not_count_as_empty_files(self):
        data = self.summary(2, self.root / "unavailable.log")
        self.assertEqual(data["unreadable_inputs"], [1])
        self.assertEqual(data["complete_inputs"], 0)
        self.assertEqual(data["records_checked"], 0)

    def test_allowed_findings_do_not_count_toward_the_threshold(self):
        allow = self.file("exceptions.toml", '[[allow]]\ncheck = "direction-in-program"\nfield = "Image"\n'
                          'text = "billing-private"\nreason = "internal review"\n')
        log = self.file("events.jsonl", ONE * 3 + CLEAN)
        data = self.summary(0, log, "--allow", allow, "--fail-on", "low")
        self.assertEqual(data["allowed_findings"], 3)
        self.assertEqual(data["flagged_records"], 0)
        self.assertEqual(data["findings"], 0)
        self.assertFalse(data["threshold_hit"])
        self.assertNotIn("internal review", json.dumps(data))
        log.write_text(TWO, encoding="utf-8")
        data = self.summary(1, log, "--allow", allow, "--fail-on", "high")
        self.assertEqual((data["allowed_findings"], data["flagged_records"], data["findings"]), (1, 1, 1))

    def test_custom_checks_in_parallel_and_sequential_scans(self):
        self.addCleanup(forget, "internal-report-test")
        settings = self.file("settings.toml", """
[[check]]
id = "internal-report-test"
severity = "medium"
title = "Internal review"
why = "Test event"
pattern = "unapproved-release"
todo = "Check the change record."
""")
        first = self.file("a.log", "unapproved-release\n")
        second = self.file("b.log", "routine\nunapproved-release\n")
        args = [first, second, "--config", settings]
        single = self.summary(0, *args, "--jobs", "1", "--fail-on", "high")
        parallel = self.summary(0, *args, "--jobs", "2", "--fail-on", "high")
        self.assertEqual(single, parallel)
        self.assertEqual(single["by_severity"], {"medium": 2, "high": 0, "low": 0})
        self.assertEqual(single["records_checked"], 3)
        self.assertFalse(single["threshold_hit"])
        self.assertNotIn("internal-report-test", json.dumps(single))
        self.assertTrue(self.summary(1, *args, "--jobs", "1", "--fail-on", "medium")["threshold_hit"])

    def test_summary_from_config_and_minimum_override(self):
        settings = self.file("settings.toml", '[scan]\nformat = "summary"\nmin-records = 2\nfail-on = "high"\n')
        log = self.file("events.jsonl", ONE)
        code, out, err = self.scan(log, "--config", settings)
        data = json.loads(out)
        self.assertEqual(code, 2, err)
        self.assertEqual(data["min_records"], 2)
        self.assertFalse(data["minimum_met"])
        self.assertTrue(data["threshold_hit"])
        code, out, err = self.scan(log, "--config", settings, "--min-records", "1")
        self.assertEqual(code, 1, err)
        self.assertTrue(json.loads(out)["minimum_met"])

    def test_short_scans_keep_their_detailed_output(self):
        log = self.file("events.jsonl", ONE)
        code, out, err = self.scan(log, "--format", "json", "--min-records", "2", "--fail-on", "high")
        self.assertEqual(code, 2)
        self.assertIn("2", err)
        self.assertEqual(json.loads(out)["check"], "direction-in-program")

    def test_minimum_must_be_a_nonnegative_integer(self):
        log = self.file("events.jsonl", ONE)
        for args in (("--min-records", "-1"), ("--config", self.file("negative.toml", "[scan]\nmin-records = -1")),
                     ("--config", self.file("boolean.toml", "[scan]\nmin-records = true"))):
            with self.subTest(args=args):
                code, out, err = self.scan(log, "--format", "summary", *args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("min-records", err)

    def test_incompatible_options_never_create_an_output_or_contact_a_service(self):
        log = self.file("events.jsonl", ONE)
        baseline = self.root / "baseline.toml"
        with mock.patch("sarab.__main__.ask_virustotal", side_effect=AssertionError("unexpected request")):
            for args in (("--json",), ("--baseline", baseline), ("--virustotal",)):
                with self.subTest(args=args):
                    code, out, err = self.scan(log, "--format", "summary", *args)
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("summary", err.lower())
        self.assertFalse(baseline.exists())

    def test_report_file_contains_only_the_summary(self):
        log = self.file("private-source.jsonl", ONE)
        path = self.root / "report.json"
        code, out, err = self.scan(log, "--format", "summary", "--out", path)
        self.assertEqual((code, out), (0, ""), err)
        report = path.read_text(encoding="utf-8")
        self.assertNotIn("private", report)
        self.assertNotIn(self.root.name, report)
        self.assertEqual(json.loads(report), self.summary(0, log))


if __name__ == "__main__":
    unittest.main()
