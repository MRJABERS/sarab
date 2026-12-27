"""The tricks, the suggested rules and the rule matcher. No internet or Sigma download needed."""
import html
import json
import tempfile
import unittest
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

import sarab
from sarab.display import on_screen, reveal
from sarab.engine_check import check
from sarab.matcher import Rule, hits, load_rules
from sarab.measure import false_alarms, measure
from sarab.report import build, true_order
from sarab.tricks import TRICKS, process

RULES = Path(sarab.__file__).with_name("rules")
TRICK = {t.id: t for t in TRICKS}
RULE_ID = "11111111-2222-4333-8444-555555555555"


def rule(detection):
    return Rule(SigmaRule.from_dict({
        "title": "Test", "id": RULE_ID, "status": "test", "level": "high",
        "logsource": {"category": "process_creation", "product": "windows"}, "detection": detection}), "x.yml")


def fires(detection, **event):
    return rule(detection).matches({"category": "process_creation", **event})


class DisplayTests(unittest.TestCase):
    def test_programs_look_like_documents(self):
        for name in ("reversed-name", "arabic-direction"):
            with self.subTest(name):
                real = TRICK[name].show
                self.assertTrue(real.endswith("exe"))
                self.assertTrue(on_screen(real).endswith(".pdf"))

    def test_folder_names_swap_places(self):
        first, second = TRICK["swapped-folders"].show.split()[1:3]
        shown = on_screen(TRICK["swapped-folders"].show)
        self.assertLess(shown.index(second[::-1]), shown.index(first[::-1]))   # drawn letters run right to left

    def test_hidden_joiner_is_invisible(self):
        self.assertEqual(on_screen(TRICK["hidden-joiner"].show), "mimikatz.exe")

    def test_reveal_spells_out_special_characters(self):
        self.assertEqual(reveal("a\u202eb\u0665"), "a[U+202E]b[U+0665]")

    def test_python_reads_arabic_digits_as_numbers(self):
        self.assertEqual(int(TRICK["arabic-port"].show.split()[-1]), 4444)


class MatcherTests(unittest.TestCase):
    def test_wildcards_and_letter_case(self):
        d = {"s": {"Image|endswith": "\\CMD.exe"}, "condition": "s"}
        self.assertTrue(fires(d, Image="C:\\Windows\\cmd.EXE"))
        self.assertFalse(fires(d, Image="C:\\Windows\\cmd.exe.txt"))

    def test_filters_remove_a_match(self):
        d = {"s": {"CommandLine|contains": "run"}, "f": {"User": "admin"}, "condition": "s and not f"}
        self.assertTrue(fires(d, CommandLine="run it"))
        self.assertFalse(fires(d, CommandLine="run it", User="admin"))

    def test_all_needs_every_value(self):
        d = {"s": {"CommandLine|contains|all": ["one", "two"]}, "condition": "s"}
        self.assertTrue(fires(d, CommandLine="two one"))
        self.assertFalse(fires(d, CommandLine="one"))

    def test_dash_variants_are_understood(self):         # 85 public rules were skipped before this worked
        d = {"s": {"CommandLine|contains|windash": " -enc "}, "condition": "s"}
        self.assertTrue(fires(d, CommandLine="powershell /enc abc"))
        self.assertFalse(fires(d, CommandLine="powershell enc abc"))

    def test_rules_we_cannot_check_are_reported(self):
        r = rule({"s": {"CommandLine|expand": "%unknown%"}, "condition": "s"})
        self.assertEqual(hits([r], process("a.exe")), ([], [r]))


class EngineCheckTests(unittest.TestCase):
    def test_counts_matches_and_missing_samples(self):
        good = rule({"s": {"Image|endswith": "a.exe"}, "condition": "s"})
        event = {"Event": {"System": {"EventID": 1}, "EventData": {"Image": "C:\\a.exe"}}}
        other = {"Event": {"System": {"EventID": 1}, "EventData": {"Image": "C:\\b.exe"}}}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp, "regression_data", "rules", "windows", "one")
            folder.mkdir(parents=True)
            (folder / "info.yml").write_text(yaml.safe_dump({"rule_metadata": [{"id": RULE_ID}]}))
            self.assertEqual(check([good], tmp), (0, [], ["Test"]))             # sample file is missing
            sample = folder / f"{RULE_ID}.json"
            sample.write_text(json.dumps(other) + "\n" + json.dumps(event))     # two events in one file
            self.assertEqual(check([good], tmp), (1, [], []))
            sample.write_text(json.dumps(other))
            self.assertEqual(check([good], tmp), (0, [("Test", "did not match")], []))


class SuggestedRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules, cls.problems = load_rules(RULES)

    def test_every_rule_loads(self):
        self.assertEqual(self.problems, [])
        self.assertEqual({r.path.name for r in self.rules}, {t.fix for t in TRICKS if t.fix})

    def test_each_trick_is_caught_by_its_rule_and_the_plain_version_is_not(self):
        for t in TRICKS:
            with self.subTest(t.id):
                self.assertEqual([r.path.name for r in hits(self.rules, t.tricked)[0]], [t.fix] if t.fix else [])
                self.assertEqual(hits(self.rules, t.plain)[0], [])

    def test_only_the_known_false_alarm(self):
        self.assertEqual([(e["Image"][-5:], names) for e, names in false_alarms(self.rules)],
                         [("\u200f.exe", ["Text Direction Character In Program Name"])])

    def test_every_trick_has_a_rule_or_a_reason(self):
        for t in TRICKS:
            self.assertTrue(bool(t.fix) != bool(t.no_rule), t.id)

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({r.id for r in self.rules}), len(self.rules))


class ReportTests(unittest.TestCase):
    def test_log_text_cannot_become_html(self):
        shown = true_order("<img src=x onerror=alert(1)>\u202e")
        self.assertNotIn("<img", shown)
        self.assertIn("U+202E", shown)

    def test_page_shows_every_trick(self):
        ours, _ = load_rules(RULES)
        page = build(measure([], ours), 0, [], [], [])
        for t in TRICKS:
            self.assertIn(html.escape(t.name), page)


if __name__ == "__main__":
    unittest.main()
