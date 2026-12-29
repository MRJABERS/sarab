"""Scan output for other tools: JSON lines, CSV, SARIF, standard input and exit codes."""
import csv
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from sarab import output
from sarab.__main__ import main
from sarab.checks import CHECKS
from sarab.display import DIRECTION, HIDDEN

EVENTS = ('{"Image": "C:\\\\Users\\\\huda\\\\invoice\\u202efdp.exe"}\n'
          '{"CommandLine": "=cmd|\' /C calc\'!A0"}\n'
          '{"CommandLine": "ping \\u0627\\u0644\\u0633\\u0644\\u0627\\u0645"}\n')


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.log = Path(self.folder.name, "events.jsonl")
        self.log.write_text(EVENTS, encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def sarab(self, *args, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            if stdin is not None:
                with mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(stdin.encode()))):
                    code = main(list(args))
            else:
                code = main(list(args))
        return code, out.getvalue()

    def test_json_lines_reveal_hidden_characters(self):
        code, out = self.sarab("scan", str(self.log), "--format", "json")
        rows = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(code, 0)
        self.assertEqual(rows[0]["check"], "direction-in-program")
        self.assertIn("[U+202E]", rows[0]["real"])

    def test_no_hidden_or_terminal_characters_in_any_format(self):
        for form in ("text", "json", "csv", "sarif"):
            out = self.sarab("scan", str(self.log), "--format", form)[1]
            for ch in DIRECTION + HIDDEN + "\x1b":
                self.assertNotIn(ch, out, form)

    def test_csv_cannot_start_a_spreadsheet_formula(self):
        log = Path(self.folder.name, "formula.jsonl")
        log.write_text('{"=cm\\u200bd": "x"}\n', encoding="utf-8")       # the field name starts with =
        out = self.sarab("scan", str(log), "--format", "csv")[1]
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0][0], "file")
        self.assertEqual(rows[1][6], "'=cm[U+200B]d")
        self.assertTrue(all(not cell.startswith(("=", "+", "-", "@")) for row in rows[1:] for cell in row))

    def test_sarif_has_every_check_and_line_numbers(self):
        out = self.sarab("scan", str(self.log), "--format", "sarif")[1]
        run = json.loads(out)["runs"][0]
        self.assertEqual(json.loads(out)["version"], "2.1.0")
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], [c.id for c in CHECKS])
        first = run["results"][0]
        self.assertEqual(first["level"], "error")
        self.assertEqual(first["locations"][0]["physicalLocation"]["region"], {"startLine": 1})
        self.assertTrue(first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file:///"))
        for rule in run["tool"]["driver"]["rules"]:
            self.assertIn(rule["properties"]["security-severity"], ("8.0", "5.0", "2.0"))

    def test_relative_paths_stay_relative(self):
        self.assertEqual(output.artifact("logs\\a.json"), "logs/a.json")
        self.assertEqual(output.artifact("-"), "stdin")

    def test_out_file(self):
        target = Path(self.folder.name, "result.sarif")
        for _ in range(2):                              # a second run replaces the file, it does not add to it
            self.sarab("scan", str(self.log), "--format", "sarif", "--out", str(target))
        json.loads(target.read_text(encoding="utf-8"))

    def test_standard_input(self):
        code, out = self.sarab("scan", "-", "--format", "json", stdin=EVENTS)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.splitlines()[0])["file"], "-")

    def test_fail_on(self):
        self.assertEqual(self.sarab("scan", str(self.log))[0], 0)
        self.assertEqual(self.sarab("scan", str(self.log), "--fail-on", "high")[0], 1)
        self.assertEqual(self.sarab("scan", str(self.log), "--fail-on", "low")[0], 1)
        clean = Path(self.folder.name, "clean.log")
        clean.write_text("all good\n", encoding="utf-8")
        self.assertEqual(self.sarab("scan", str(clean), "--fail-on", "low")[0], 0)

    def test_errors_beat_findings(self):
        missing = str(Path(self.folder.name, "missing.log"))
        self.assertEqual(self.sarab("scan", str(self.log), missing, "--fail-on", "high")[0], 2)

    def test_threshold_order(self):
        self.assertTrue(output.at_least("high", "medium"))
        self.assertFalse(output.at_least("low", "medium"))
        self.assertFalse(output.at_least("high", "never"))


if __name__ == "__main__":
    unittest.main()


class HtmlReportTests(unittest.TestCase):
    def test_report_is_safe_and_complete(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.jsonl")
            log.write_text(EVENTS + '{"CommandLine": "<script>al\\u200bert(1)</script>"}\n', encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["scan", str(log), "--format", "html"]), 0)
        page = out.getvalue()
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script>", page)                     # log text is escaped
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src 'none'", page)              # the page may not load or run anything
        self.assertIn("T1036.002", page)
        self.assertIn("4 records checked", page)
        for ch in DIRECTION + HIDDEN + "\x1b":
            self.assertNotIn(ch, page)
