"""Every check names its MITRE technique and says what to do, in English and Arabic."""
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sarab.__main__ import main
from sarab.advice import ADVICE
from sarab.code import CODE_CHECKS
from sarab.checks import CHECKS
from sarab.web import result

ARABIC = re.compile("[\u0600-\u06ff]")


class AdviceTests(unittest.TestCase):
    def test_every_check_has_advice(self):
        self.assertEqual(sorted(ADVICE), sorted(c.id for c in CHECKS + CODE_CHECKS))

    def test_techniques_and_links_are_well_formed(self):
        for check, a in ADVICE.items():
            with self.subTest(check):
                self.assertRegex(a.technique, r"^(T\d{4}(\.\d{3})?|AML\.T\d{4})$")
                self.assertTrue(a.url.startswith(("https://attack.mitre.org/techniques/T", "https://atlas.mitre.org/")))
                if a.technique.startswith("T"):
                    self.assertTrue(a.url.endswith(a.technique.replace(".", "/") + "/"))
                self.assertGreater(len(a.todo), 30)
                self.assertTrue(ARABIC.search(a.todo_ar))

    def test_shown_in_every_output(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.jsonl")
            log.write_text(json.dumps({"Image": "C:\\invoice\u202efdp.exe"}) + "\n", encoding="utf-8")
            outputs = {}
            for form in ("text", "json", "csv", "sarif"):
                out = io.StringIO()
                with redirect_stdout(out):
                    main(["scan", str(log), "--format", form])
                outputs[form] = out.getvalue()
        self.assertIn("ATT&CK: T1036.002", outputs["text"])
        self.assertEqual(json.loads(outputs["json"].splitlines()[0])["technique"], "T1036.002")
        self.assertIn("T1036.002", outputs["csv"])
        rule = json.loads(outputs["sarif"])["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["helpUri"], "https://attack.mitre.org/techniques/T1036/002/")
        self.assertIn("external/mitre/attack/T1036.002", rule["properties"]["tags"])

    def test_web_page_gets_both_languages(self):
        data = result([("line 1", {"Image": "C:\\invoice\u202efdp.exe"})])
        check = data["checks"]["direction-in-program"]
        self.assertTrue(ARABIC.search(check["todo_ar"]))
        self.assertTrue(check["technique"].startswith("T1036.002"))


if __name__ == "__main__":
    unittest.main()
