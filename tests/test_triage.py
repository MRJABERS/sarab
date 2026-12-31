"""The details for an analyst: ids, reasons, evidence, searches and next steps."""
import csv
import io
import json
import re
import tempfile
import unicodedata
import unittest
from pathlib import Path

from sarab import output
from sarab.advice import ADVICE
from sarab.checks import CHECKS
from sarab.code import CODE_CHECKS, scan_code
from sarab.scan import scan
from sarab.tricks import TRICKS
from sarab.triage import KIND, hunt, ids, reason, seen, steps, triage

SHA = "ab" * 32
EVENT = {"UtcTime": "2026-12-31 08:00:00", "Computer": "PC1", "Image": "C:\\Temp\\invoice\u202efdp.exe",
         "Hashes": f"SHA256={SHA}"}


def find(*records):
    return scan((f"line {i}", r) for i, r in enumerate(records, 1)).findings


def pattern(finding, name="spl"):
    """The regular expression inside a search, as Python writes it."""
    text = hunt(finding)[name]
    inside = re.search(r'"(\(\?i\).*?)"', text)[1].replace("\\\\", "\\")
    return re.compile(re.sub(r"\\x\{([0-9A-F]+)\}", lambda m: re.escape(chr(int(m[1], 16))), inside))


class IdTests(unittest.TestCase):
    def test_the_same_finding_keeps_its_id(self):
        alone = find(EVENT)[0]
        later = find({"a": "x"}, {"a": "y"}, dict(reversed(EVENT.items())))[0]
        self.assertEqual(ids(alone), ids(later))
        # Written down, so a change of the way ids are made is noticed: tickets hold the old ones.
        self.assertEqual(ids(alone), ("SF-365862bad0158ceb", "SI-462736225f2a0671"))

    def test_another_record_is_another_incident(self):
        a, b = find(EVENT, {**EVENT, "UtcTime": "2026-12-31 08:00:01"})
        self.assertNotEqual(ids(a)[0], ids(b)[0])
        self.assertNotEqual(ids(a)[1], ids(b)[1])

    def test_one_record_is_one_incident(self):
        found = find({**EVENT, "CommandLine": "mimi\u200bkatz"})
        self.assertEqual(len(found), 2)
        self.assertEqual(len({ids(f)[1] for f in found}), 1)
        self.assertEqual(len({ids(f)[0] for f in found}), 2)


class ReasonTests(unittest.TestCase):
    def test_the_reason_fits_the_severity(self):
        high = find(EVENT)[0]
        self.assertTrue(reason(high)[0].startswith("High: "))
        self.assertIn(f"Score {high.score} of 100.", reason(high)[0])
        self.assertIn(f"{high.score} من 100", reason(high)[1])

    def test_a_raised_finding_says_so(self):
        raised = [f for f in find({"Image": "C:\\Temp\\p\u0430yload.exe", "CommandLine": "powershell \u2013enc mimi\u200bkatz",
                                   "ParentImage": "C:\\x\\winword.exe"}) if f.raised]
        self.assertTrue(raised)
        for f in raised:
            self.assertTrue(reason(f)[0].startswith("Raised from medium to high, because the record has a second trick"))
            self.assertIn("رُفع من متوسط إلى مرتفع", reason(f)[1])


class StepTests(unittest.TestCase):
    def test_every_check_has_its_own_kind_of_steps(self):
        self.assertEqual(sorted(KIND), sorted(c.id for c in CHECKS + CODE_CHECKS))
        self.assertEqual(sorted(KIND), sorted(ADVICE))

    def test_both_languages(self):
        for check in [*KIND, "a-check-of-a-team"]:
            contain, verify, contain_ar, verify_ar = steps(check)
            for text in (contain, verify):
                self.assertTrue(text.isascii() and text.endswith("."), text)
            for text in (contain_ar, verify_ar):
                self.assertRegex(text, "^[\u0600-\u06ff]")


class EvidenceTests(unittest.TestCase):
    def test_stored_and_seen(self):
        e = triage(find(EVENT)[0])["evidence"]
        self.assertIn("invoice[U+202E]fdp.exe", e["stored"])
        self.assertIn("invoiceexe.pdf", e["seen"])
        self.assertEqual(e["characters"], ["U+202E RIGHT-TO-LEFT OVERRIDE"])
        self.assertNotIn("coded", e)

    def test_the_coded_form_is_kept(self):
        e = triage(find({"c-uri": "/a?f=invoice%E2%80%AEfdp.exe"})[0])["evidence"]
        self.assertIn("%E2%80%AE", e["coded"])

    def test_seen_cannot_control_a_screen(self):
        shown = seen("a\x1b]0;x\x07b\x9b31m\u202ec\r\nd\u2066\ue000\x00")
        self.assertFalse([ch for ch in shown if unicodedata.category(ch)[0] == "C"])


class HuntTests(unittest.TestCase):
    def test_every_trick_can_be_found_again(self):
        """The search for a finding has to match the record that it came from."""
        checked = 0
        for t in TRICKS:
            for f in find(t.tricked):
                with self.subTest(t.name, check=f.check):
                    for name in ("kql", "spl"):
                        self.assertTrue(any(pattern(f, name).search(v) for v in t.tricked.values()), hunt(f)[name])
                    checked += 1
        self.assertGreaterEqual(checked, len(TRICKS))

    def test_the_hash_is_searched_too(self):
        for text in hunt(find(EVENT)[0]).values():
            self.assertIn(SHA, text)

    def test_text_from_the_log_cannot_change_the_search(self):
        bad = 'a"|delete*\\`\n$(x)\'\u202e") or 1==1 // | outputlookup z.exe'
        plain = [re.sub(r"\\+[xu]\{[0-9A-Fa-f]+\}|[A-Za-z0-9? _%-]", "", q)
                 for q in hunt(find({"CommandLine": "x\u202ey.exe"})[0]).values()]
        found = find({"CommandLine": bad}, {"CommandLine": bad.replace(" ", "")})
        self.assertGreaterEqual(len(found), 2)
        for f in found:
            left = [re.sub(r"\\+[xu]\{[0-9A-Fa-f]+\}(?:\{1,2\})?|[A-Za-z0-9? _%-]", "", q) for q in hunt(f).values()]
            self.assertEqual(left, plain)
            self.assertTrue(all(q.isascii() and q.isprintable() for q in hunt(f).values()))

    def test_web_fields_search_web_logs(self):
        q = hunt(find({"c-uri": "/a?f=invoice\u202efdp.exe"})[0])
        self.assertIn("_Im_WebSession", q["kql"])
        self.assertIn("url.original", q["eql"])

    def test_a_long_value_gives_a_short_search(self):
        f = find({"CommandLine": "x" * 5000 + "\u202e" + "y" * 5000 + ".exe"})[0]
        self.assertLess(len(f.word), 100)
        self.assertIn("\u202e", f.word)

    def test_source_code_has_no_search(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.py").write_text("x = 1  # \u202e y\n", encoding="utf-8")
            results = scan_code([folder])[0]
        findings = [f for _, r in results for f in r.findings]
        self.assertTrue(findings)
        self.assertEqual([hunt(f) for f in findings], [{}] * len(findings))


class OutputTests(unittest.TestCase):
    def results(self, event=EVENT):
        return [("a.jsonl", scan([("line 1", event)]))]

    def test_every_output_has_the_same_ids(self):
        found = self.results()
        fid, incident = ids(found[0][1].findings[0])
        row = next(csv.DictReader(io.StringIO(output.csv_text(found))))
        line = json.loads(output.json_lines(found).splitlines()[0])
        result = json.loads(output.sarif(found))["runs"][0]["results"][0]["properties"]
        for part in (row, line, result):
            self.assertEqual((part["id"], part["incident"]), (fid, incident))
        self.assertIn(fid, output.html_report(found))
        self.assertIn(f"externalId={fid}", output.cef_lines(found))

    def test_sarif_rules_say_what_to_do_in_both_languages(self):
        for rule in json.loads(output.sarif([]))["runs"][0]["tool"]["driver"]["rules"]:
            self.assertIn(steps(rule["id"])[0], rule["help"]["text"])
            self.assertIn(steps(rule["id"])[3], rule["help"]["text"])

    def test_the_html_report_holds_no_markup_from_the_log(self):
        page = output.html_report(self.results({"CommandLine": "\"><script>x\u202ey</script>.exe <img src=x onerror=y>"}))
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)

    def test_no_column_starts_a_formula(self):
        for start in ("=", "+", "-", "@", " =", "\u00a0=", "\u3000@", "\uff1d", "\t="):
            text = output.csv_text(self.results({"CommandLine": start + "cmd|x\u202e'!A1.exe"}))
            for row in csv.reader(io.StringIO(text)):
                for cell in row:
                    self.assertNotRegex(cell.lstrip(), "^[=+@\uff1d\uff0b\uff0d\uff20-]", ascii(start))


if __name__ == "__main__":
    unittest.main()
