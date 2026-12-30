"""Allow files: findings a team has checked and decided are safe."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path

from sarab import allow
from sarab.__main__ import main
from sarab.tricks import process
from sarab.scan import Finding, scan

# An honest name, but the mark moves the number, so Sarab reports it until a team allows it.
PRINTER = process("C:\\Users\\huda\\Downloads\\\u062a\u062b\u0628\u064a\u062a 2\u200f.exe")


def finding(check="direction-in-program", field="Image", text="setup\u200f.exe", where="line 3"):
    return Finding(check, "high", where, field, text, False)


class AllowFileTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.folder.cleanup()

    def file(self, text, name="allow.toml"):
        path = Path(self.folder.name, name)
        path.write_text(text, encoding="utf-8")
        return str(path)

    def rules(self, text):
        return allow.load(self.file(text))

    def test_clear_errors(self):
        cases = {'[[allow]]\ncheck = "override"\n': "add a reason",
                 '[[allow]]\nchek = "override"\nreason = "x"\n': "unknown key chek",
                 '[[allow]]\ncheck = "no-such-check"\nreason = "x"\n': "no check called",
                 '[[allow]]\nreason = "x"\n': "say what to allow",
                 '[[allow]\n': "not valid TOML",
                 '[settings]\nx = 1\n': "only [[allow]] entries"}
        for text, message in cases.items():
            with self.subTest(text):
                with self.assertRaises(allow.AllowError) as e:
                    self.rules(text)
                self.assertIn(message, str(e.exception))
        with self.assertRaises(allow.AllowError):
            allow.load(str(Path(self.folder.name, "missing.toml")))

    def test_matching(self):
        rules = self.rules('[[allow]]\ncheck = ["direction-in-program", "override"]\nfield = "Im*"\n'
                           'file = "*.jsonl"\ntext = "[U+200F].exe"\nreason = "printer"\n')
        self.assertEqual(allow.reason(rules, finding(), "logs/a.jsonl"), "printer")
        self.assertIsNone(allow.reason(rules, finding(), "logs/a.csv"))                 # other file
        self.assertIsNone(allow.reason(rules, finding(field="CommandLine"), "a.jsonl"))  # other field
        self.assertIsNone(allow.reason(rules, finding(check="hidden-in-word"), "a.jsonl"))
        self.assertIsNone(allow.reason(rules, finding(text="setup.exe"), "a.jsonl"))    # other text

    def test_text_matches_stored_or_revealed_form(self):
        raw = self.rules('[[allow]]\ntext = "setup\\u200f.exe"\nreason = "x"\n')
        shown = self.rules('[[allow]]\ntext = "setup[U+200F].exe"\nreason = "x"\n')
        self.assertEqual(allow.reason(raw, finding(), "a"), "x")
        self.assertEqual(allow.reason(shown, finding(), "a"), "x")

    def test_allowed_findings_are_counted_not_reported(self):
        rules = self.rules('[[allow]]\ncheck = "direction-in-program"\ntext = "\u062a\u062b\u0628\u064a\u062a"\n'
                           'reason = "Arabic printer installer"\n')
        report = scan([("line 1", PRINTER)], allow=lambda f, file: allow.reason(rules, f, file), file="a.jsonl")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.total, 0)
        self.assertGreaterEqual(report.allowed_count, 1)
        self.assertEqual(report.allowed[0][1], "Arabic printer installer")

    def run_sarab(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(list(args))
        return code, out.getvalue()

    def test_baseline_then_allow_leaves_nothing_new(self):
        log = self.file("", "events.jsonl")
        with redirect_stdout(io.StringIO()):
            main(["export", log])
        base = str(Path(self.folder.name, "base.toml"))
        self.assertEqual(self.run_sarab("scan", log, "--baseline", base, "--fail-on", "high")[0], 1)
        allow.load(base)                                # the baseline is a valid allow file
        code, out = self.run_sarab("scan", log, "--allow", base, "--fail-on", "low")
        self.assertEqual(code, 0)
        self.assertIn("nothing suspicious (34 more allowed", out)

    def test_sarif_shows_allowed_findings_as_dismissed(self):
        log = self.file(json.dumps(PRINTER) + "\n", "events.jsonl")
        rules = self.file('[[allow]]\ncheck = "direction-in-program"\nreason = "printer"\nbroad = true\n')
        sarif = json.loads(self.run_sarab("scan", log, "--allow", rules, "--format", "sarif")[1])
        dismissed = [r for r in sarif["runs"][0]["results"] if "suppressions" in r]
        self.assertTrue(dismissed)
        self.assertEqual(dismissed[0]["suppressions"], [{"kind": "external", "status": "accepted", "justification": "printer"}])

    def test_unchecked_baseline_is_still_under_review(self):
        log, base = self.file(json.dumps(PRINTER) + "\n", "events.jsonl"), str(Path(self.folder.name, "base.toml"))
        self.run_sarab("scan", log, "--baseline", base)
        sarif = json.loads(self.run_sarab("scan", log, "--allow", base, "--format", "sarif")[1])
        states = {r["suppressions"][0]["status"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(states, {"underReview"})

    def test_wrong_kinds_of_values(self):
        start = '[[allow]]\ntext = "setup"\nreason = "x"\n'
        for line, message in {"owner = 5": "owner must be text", 'expires = "soon"': "expires must be a date",
                              "expires = 5": "expires must be a date", 'broad = "yes"': "broad must be true or false",
                              "field = [1]": "field must be text"}.items():
            with self.subTest(line), self.assertRaisesRegex(allow.AllowError, message):
                self.rules(start + line)
        with self.assertRaisesRegex(allow.AllowError, "add a reason"):
            self.rules('[[allow]]\ntext = "setup"\nreason = " "\n')

    def test_entries_that_silence_too_much_need_broad(self):
        broad = ('check = "override"', 'file = "*"', 'check = "override"\nfile = "*.jsonl"', 'text = " "', 'text = "e"',
                 'check = "override"\nfield = "*"', 'check = "override"\nfield = "[!x]*"', 'file = "logs/app.jsonl"',
                 'check = "override"\nfile = "**/*.py"', 'where = "line 1"', 'check = "override"\nfile = "????"')
        for entry in broad:
            text = f'[[allow]]\n{entry}\nreason = "x"\n'
            with self.subTest(entry):
                with self.assertRaisesRegex(allow.AllowError, "broad = true"):
                    self.rules(text)
                with self.assertRaisesRegex(allow.AllowError, "broad = true"):
                    self.rules(text + "broad = false\n")
                self.assertEqual(len(self.rules(text + "broad = true\n")), 1)
        for entry in ('text = "setup"', 'check = "override"\nfile = "tests/*"', 'text = "\\u202e"',
                      'check = "override"\nfield = "CommandLine"', 'check = "override"\nwhere = "line 1"'):
            with self.subTest(entry):
                self.assertEqual(len(self.rules(f'[[allow]]\n{entry}\nreason = "x"\n')), 1)

    def test_entries_end(self):
        for written in ("2027-06-30", '"2027-06-30"', "2027-06-30T10:00:00"):
            rules = self.rules(f'[[allow]]\ntext = "setup"\nreason = "x"\nowner = "Huda"\nexpires = {written}\n')
            for day, allowed, warning in ((date(2027, 6, 1), "x", None), (date(2027, 6, 20), "x", "ends after"),
                                          (date(2027, 6, 30), "x", "ends after"), (date(2027, 7, 1), None, "ended on")):
                self.assertEqual(allow.reason(rules, finding(), "a", day), allowed)
                said = allow.warnings(rules, day)
                self.assertEqual(len(said), 1 if warning else 0)
                if warning:
                    self.assertIn(warning, said[0])
                    self.assertIn("entry 1", said[0])
                    self.assertIn("Ask Huda.", said[0])

    def test_ended_entry_in_a_scan(self):
        log = self.file(json.dumps(PRINTER) + "\n", "events.jsonl")
        rules = self.file('[[allow]]\ncheck = "direction-in-program"\nfield = "*"\nreason = "x"\nbroad = true\n'
                          "expires = 2020-01-01\n")
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(main(["scan", log, "--allow", rules, "--fail-on", "low"]), 1)
        self.assertIn("ended on 2020-01-01", err.getvalue())

    def test_bad_allow_file_stops_the_scan(self):
        log = self.file("x\n", "a.log")
        self.assertEqual(self.run_sarab("scan", log, "--allow", self.file("[[allow]]\n"))[0], 2)


if __name__ == "__main__":
    unittest.main()
