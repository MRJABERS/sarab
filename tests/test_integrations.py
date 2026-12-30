"""The SIEM packages in integrations/: up to date, well formed, and their patterns find Sarab's tricks.
The patterns run in RE2, the engine that Sentinel and Cortex use."""
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import re2

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_integrations as build  # noqa: E402

from sarab.normal import NORMAL  # noqa: E402
from sarab.scan import scan  # noqa: E402
from sarab.tricks import TRICKS  # noqa: E402
from sarab.watch import cef  # noqa: E402

HERE = ROOT / "integrations"
FIELD = {"ProcessCommandLine": "CommandLine", "CommandLine": "CommandLine", "FolderPath": "Image",
         "NewProcessName": "Image", "Url": "uri", "HttpUserAgent": "agent",
         "action_process_image_command_line": "CommandLine", "action_process_image_path": "Image"}


def value(event, field):
    name = FIELD[field]
    if name == "uri":
        return event.get("c-uri", event.get("cs-uri-query"))
    if name == "agent":
        return event.get("cs-user-agent", event.get("c-useragent"))
    return event.get(name)


def fires(rules, event):
    """Titles of the (title, field, pattern) rules that match the event."""
    return [t for t, field, pattern in rules
            if (text := value(event, field)) is not None and re2.search(pattern, text)]


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.template = json.loads((HERE / "sentinel/azuredeploy.json").read_text(encoding="utf-8"))
        self.rules = self.template["resources"]

    def patterns(self, kind):
        found = []
        for r in self.rules:
            m = re.search(r'where (\w+) matches regex "((?:[^"\\]|\\.)*)"$', r["properties"]["query"])
            if m and kind in r["condition"]:
                found.append((r["properties"]["displayName"], m[1], re.sub(r"\\(.)", r"\1", m[2])))
        return found

    def test_each_choice_finds_its_tricks_and_no_normal_event(self):
        for kind, rules, caught in (("'defender'", 12, 13), ("'security'", 10, 11), ("includeWebRules", 2, 2)):
            with self.subTest(kind=kind):
                patterns = self.patterns(kind)
                self.assertEqual(len(patterns), rules)
                self.assertEqual(sum(bool(fires(patterns, t.tricked)) for t in TRICKS), caught)
                self.assertEqual([t.id for t in TRICKS if fires(patterns, t.plain)], [])
                alarms = [e for e in NORMAL if fires(patterns, e)]
                self.assertLessEqual(len(alarms), 1)            # the known one: an Arabic program with its own mark

    def test_azure_accepts_the_values(self):
        names = [r["name"] for r in self.rules]
        self.assertEqual(len(set(names)), len(names))
        for r in self.rules:
            p = r["properties"]
            self.assertIn(p["severity"], ("High", "Medium", "Low", "Informational"))
            self.assertLessEqual(set(p["tactics"]), {"DefenseEvasion", "Execution"})
            self.assertTrue(p["tactics"])
            for t in p["techniques"]:
                self.assertRegex(t, r"^T\d{4}$")                # Sentinel refuses T1036.002 here
            self.assertLessEqual(len(p["query"]), 10000)

    def test_hidden_characters_are_written_as_codes(self):
        for path in HERE.rglob("*.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            for r in data["resources"] if "resources" in data else data:
                query = r["properties"]["query"] if "properties" in r else r["xql_query"]
                self.assertRegex(query, r"^[\n\x20-\x7e]+$")


class CortexTests(unittest.TestCase):
    # From Palo Alto's API reference for /public_api/v1/correlations/insert
    REQUIRED = {"name", "severity", "xql_query", "is_enabled", "description", "alert_name", "alert_category",
                "alert_description", "alert_fields", "execution_mode", "search_window", "simple_schedule", "timezone",
                "crontab", "suppression_enabled", "suppression_duration", "suppression_fields", "dataset",
                "user_defined_severity", "user_defined_category", "mitre_defs", "investigation_query_link",
                "drilldown_query_timeframe", "mapping_strategy"}

    def setUp(self):
        self.rules, self.findings = (json.loads((HERE / "cortex" / n).read_text(encoding="utf-8"))
                                     for n in ("correlation-rules.json", "sarab-findings-rules.json"))

    def test_every_required_field(self):
        for r in self.rules + self.findings:
            self.assertLessEqual(self.REQUIRED, set(r))
            self.assertRegex(next(iter(r["mitre_defs"])), r"^TA\d{4} - ")

    def test_patterns_find_the_tricks(self):
        patterns = []
        for r in self.rules:
            m = re.search(r'(\w+) ~= "([^"]*)"\)$', r["xql_query"])     # a " inside would end the text early
            self.assertIsNotNone(m, r["name"])
            patterns.append((r["name"], m[1], m[2]))
        self.assertEqual(sum(bool(fires(patterns, t.tricked)) for t in TRICKS), 13)
        self.assertEqual([t.id for t in TRICKS if fires(patterns, t.plain)], [])
        self.assertLessEqual(len([e for e in NORMAL if fires(patterns, e)]), 1)


class FortiSiemTests(unittest.TestCase):
    # The general patterns as Fortinet describes them
    GENERAL = {"gPatSyslogPRI": r"<\d+>", "gPatStr": r"\S+", "gPatInt": r"\d+"}

    def test_parser_reads_every_finding(self):
        xml = ET.parse(HERE / "fortisiem/sarab-parser.xml").getroot()
        patterns = self.GENERAL | {p.get("name"): p.text for p in xml.iter("pattern")}

        def python(text):
            return re.sub(r"<(\w*):(\w+)>", lambda m: (f"(?P<{m[1]}>" if m[1] else "(?:") + patterns[m[2]] + ")", text)
        recognise, parse = python(xml.findtext("eventFormatRecognizer")), python(xml.findtext(".//regex"))
        records = [("line 1", t.tricked) for t in TRICKS] + [("line 2", {"CommandLine": "a\\=b fname=x mími\u200bkatz"})]
        findings = scan(records).findings
        self.assertGreater(len(findings), 15)
        for f in findings:
            line = "<10>1 2026-12-29T10:00:00.000Z my-host sarab - - - " + cef("C:\\logs\\a b.jsonl", f)
            self.assertRegex(line, recognise)
            m = re.search(parse, line)
            self.assertIsNotNone(m, line)
            self.assertEqual((m["hostName"], m["_check"], m["fileName"]), ("my-host", f.check, "C:\\\\logs\\\\a b.jsonl"))
            self.assertIn(m["_severity"], ("8", "5", "3"))

    def test_rule_is_well_formed(self):
        rule = ET.parse(HERE / "fortisiem/sarab-rule.xml").getroot().find("Rule")
        self.assertIn('REGEXP ("Sarab-.*") AND eventSeverity >= 6', rule.findtext(".//SingleEvtConstr"))


class BuildTests(unittest.TestCase):
    def test_packages_match_the_rules(self):
        for path, data in build.files().items():
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), data,
                             f"{path.name} is old. Run: python tools/build_integrations.py")


if __name__ == "__main__":
    unittest.main()
