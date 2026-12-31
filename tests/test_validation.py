"""integrations/validation: the events set off exactly the rule they are for, in the patterns of every pack."""
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_validation as build  # noqa: E402
import check_packs  # noqa: E402

from sarab import packs  # noqa: E402
from sarab.readers import read  # noqa: E402
from sarab.scan import scan  # noqa: E402

HERE = ROOT / "integrations" / "validation"


def fires(target, event):
    """The rules of a pack that match an event, in Python's regex: test_rule_packs.py uses the real engines."""
    found = []
    for rule in packs.load(target)["rules"]:
        for field, pattern, whole in check_packs.parts(target, rule["query"]) if "query" in rule else ():
            text = check_packs.value(event, field)
            if text is not None and check_packs.run_python(pattern, [text], whole):
                found.append(rule["file"].removesuffix(".yml"))
                break
    return found


class ValidationTests(unittest.TestCase):
    def test_the_files_are_up_to_date(self):
        made = build.files()
        self.assertEqual(sorted(made), sorted(p.name for p in HERE.iterdir()))
        for name, text in made.items():
            self.assertEqual((HERE / name).read_text(encoding="utf-8"), text, name)

    def test_nothing_hidden_in_what_people_paste(self):
        for path in HERE.iterdir():
            if path.suffix != ".eql":                       # Elastic's patterns have no codes for characters
                self.assertTrue(path.read_text(encoding="utf-8").isascii(), path.name)

    def test_each_event_sets_off_its_own_rule_and_nothing_else(self):
        for target in packs.targets():
            have = {r["file"].removesuffix(".yml") for r in packs.load(target)["rules"] if "query" in r}
            for n in build.EVENTS:
                with self.subTest(target=target, event=n):
                    want = build.expected(n)
                    self.assertEqual(fires(target, build.record(n)), [want] if want in have else [])

    def test_the_scanner_agrees(self):
        with open(HERE / "events.jsonl", "rb") as f:
            records = list(read(f, "events.jsonl"))
        self.assertEqual(len(records), len(build.EVENTS))
        for where, fields in records:
            with self.subTest(fields["SarabTest"]):
                self.assertEqual(bool(scan([(where, fields)]).findings), fields["SarabExpect"] != "none")

    def test_every_rule_is_in_every_offline_query(self):
        for name in ("microsoft-offline.kql", "splunk-offline.spl"):
            text = (HERE / name).read_text(encoding="utf-8")
            for rule in build.RULES:
                self.assertEqual(text.count(f'Rule{" = " if name.endswith("kql") else "="}"{rule[:-4]}"'), 1)

    def test_the_offline_events_are_the_real_ones(self):
        text = (HERE / "microsoft-offline.kql").read_text(encoding="utf-8")
        found = [json.loads(f"[{row}]") for row in re.findall(r'^  ("\d\d", .*?),?$', text, re.M)]
        self.assertEqual(len(found), len(build.EVENTS))
        for n, expect, *values in found:
            event = build.record(n)
            self.assertEqual(expect, build.expected(n))
            self.assertEqual([unquote(v) for v in values],
                             [event.get(f, "") for f in ("CommandLine", "Image", "c-uri", "cs-user-agent")])

    def test_quotes_and_brackets_close(self):
        for path in HERE.iterdir():
            if path.suffix in (".kql", ".spl", ".xql", ".aql", ".eql"):
                text = re.sub(r"^\s*(//|--).*$", "", path.read_text(encoding="utf-8"), flags=re.M)
                quoted = r"'(?:[^']|'')*'|\"[^\"\n]*\"" if path.suffix == ".aql" else (
                    r'"[^"\n]*"' if path.suffix == ".xql" else r'"(?:[^"\\\n]|\\.)*"')
                rest = re.sub(quoted, "", text)
                self.assertNotIn('"', rest, path.name)
                for a, b in ("()", "[]"):
                    self.assertEqual(rest.count(a), rest.count(b), path.name)

    @unittest.skipUnless(shutil.which("sh"), "needs a shell")
    def test_the_linux_script_makes_these_events(self):
        script = (HERE / "linux-events.sh").read_text(encoding="utf-8")
        script = script.replace("/usr/bin/env true", "show true").replace("curl -s -o /dev/null", "show curl")
        script = "show() { for a in \"$@\"; do printf '%s\\001' \"$a\"; done; printf '\\002'; }\n" + script
        done = subprocess.run(["sh", "-s", "http://x"], input=script.encode(), capture_output=True, check=True)
        calls = [c.split("\x01")[:-1] for c in done.stdout.decode("utf-8").split("\x02")[:-1]]
        said = [" ".join(c) for c in calls if c[0] == "true"]
        self.assertEqual(said, [build.record(n)["CommandLine"] for n in build.rows(("linux",))])
        asked = [(c[2], c[3].removeprefix("http://x")) for c in calls if c[0] == "curl"]
        self.assertEqual(asked, [(build.record(n)["cs-user-agent"], build.record(n)["c-uri"])
                                 for n in build.rows(("web",))])


if __name__ == "__main__":
    unittest.main()
