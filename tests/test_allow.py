"""Allow files: findings a team has checked and decided are safe."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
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
        rules = self.file('[[allow]]\ncheck = "direction-in-program"\nreason = "printer"\n')
        sarif = json.loads(self.run_sarab("scan", log, "--allow", rules, "--format", "sarif")[1])
        dismissed = [r for r in sarif["runs"][0]["results"] if "suppressions" in r]
        self.assertTrue(dismissed)
        self.assertEqual(dismissed[0]["suppressions"], [{"kind": "external", "justification": "printer"}])

    def test_bad_allow_file_stops_the_scan(self):
        log = self.file("x\n", "a.log")
        self.assertEqual(self.run_sarab("scan", log, "--allow", self.file("[[allow]]\n"))[0], 2)


if __name__ == "__main__":
    unittest.main()
