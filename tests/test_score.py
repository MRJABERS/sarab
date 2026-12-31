"""How sure a finding is, and when signs in the same record make it more serious."""
import json
import unittest

from sarab.allow import Rule, reason
from sarab.output import cef_lines, csv_text, html_report, sarif
from sarab.scan import scan
from sarab.score import SIGNALS

LOOKALIKE = "C:\\Tools\\upd\u0430te.exe"                  # one Cyrillic letter: medium


def finds(allow=None, **fields):
    return scan([("line 1", fields)], allow=allow).findings


class ScoreTests(unittest.TestCase):
    def test_one_sign_alone_is_not_raised(self):
        f, = finds(Image=LOOKALIKE)
        self.assertEqual((f.severity, f.raised, f.score, f.signals), ("medium", False, 55, ["program"]))
        f, = finds(Image=LOOKALIKE.replace("Tools", "Temp"), ParentImage="C:\\Office\\WINWORD.EXE")
        self.assertEqual((f.severity, f.score), ("medium", 70))     # still one trick

    def test_signs_together_are_raised(self):
        report = scan([("line 1", {"Image": "C:\\Users\\a\\Downloads\\upd\u0430te.exe", "ParentImage": "C:\\Office\\WINWORD.EXE",
                                   "CommandLine": "upd\u0430te.exe http://\u0661\u0669\u0662.0.0.1/"})])
        self.assertEqual({f.check for f in report.findings}, {"lookalike-letters", "arabic-port"})
        self.assertEqual({f.severity for f in report.findings}, {"high"})
        self.assertEqual(dict(report.counts), {"high": len(report.findings)})
        for shown in (html_report([("a", report)]), cef_lines([("a", report)]), csv_text([("a", report)])):
            self.assertIn("high" if "|" not in shown[:6] and "CEF" not in shown[:6] else "|8|", shown)
        first = json.loads(sarif([("a", report)]))["runs"][0]["results"][0]
        self.assertEqual((first["level"], first["rank"]), ("error", float(report.findings[0].score)))

    def test_low_findings_and_allowed_ones_do_not_count(self):
        pair = {"Image": LOOKALIKE, "CommandLine": "nc -p \u0661\u0662\u0663\u0664"}
        self.assertTrue(all("another" in f.signals for f in finds(**pair)))
        rule = Rule(("arabic-port",), "", "", "", "", "checked")
        f, = finds(allow=lambda f, file: reason([rule], f, file), **pair)
        self.assertEqual(f.signals, ["program"])
        copy = finds(Image=LOOKALIKE, CommandLine="robocopy ملف سجل /MIR")
        self.assertEqual({f.check: "another" in f.signals for f in copy}, {"lookalike-letters": False, "swapped-names": True})
        self.assertEqual([f.severity for f in copy if f.check == "swapped-names"], ["low"])

    def test_never_past_100_and_in_arabic(self):
        for f in finds(Image="C:\\Temp\\upd\u0430te\u202e%E2%80%8Bfdp.exe", ParentImage="mshta.exe", a="nc -p \u0661\u0662", b="a\u200bb%E2%80%AE"):
            self.assertLessEqual(f.score, 100)
        for _, _, arabic in SIGNALS.values():
            self.assertRegex(arabic, "[\u0600-\u06ff]")


if __name__ == "__main__":
    unittest.main()
