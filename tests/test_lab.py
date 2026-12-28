"""The Wazuh lab's own code. These tests do not need Wazuh or Docker."""
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent / "lab" / "wazuh"
sys.path.insert(0, str(LAB))

from load_rules import RULES, translate          # noqa: E402
from raw import apache, auditd, raw, sysmon      # noqa: E402
from wazuh_patterns import PATTERNS              # noqa: E402

from sarab.normal import NORMAL                  # noqa: E402
from sarab.tricks import TRICKS                  # noqa: E402

SARAB_FIELD = {"process.command_line": "CommandLine", "process.name": "Image",
               "user_agent.original": "cs-user-agent", "url.original": "c-uri"}


def fires(event):
    """The Wazuh patterns that match an event, checked with Python as a stand-in for Wazuh."""
    found = []
    for name, (field, pattern) in PATTERNS.items():
        value = event.get(SARAB_FIELD[field])
        if value is None:
            continue
        if field == "process.name":                     # Wazuh keeps only the file name
            value = value.replace("/", "\\").rsplit("\\", 1)[-1]
        if re.fullmatch(pattern, value, re.S):
            found.append(name)
    return found


class PatternTests(unittest.TestCase):
    def test_every_sarab_rule_has_a_wazuh_pattern(self):
        self.assertEqual(sorted(PATTERNS), sorted(p.name for p in RULES.glob("*.yml")))

    def test_patterns_avoid_what_wazuh_cannot_read(self):
        # Found in the lab on 28 Dec 2026: these never matched, or were refused, in Wazuh 5.0.0
        for name, (_, pattern) in PATTERNS.items():
            for unsupported in ("(?i)", "\\s", "\\.", "\\[", "\\x", "[[]", "/"):
                self.assertNotIn(unsupported, pattern, name)

    def test_each_trick_sets_off_its_own_rule_and_plain_versions_stay_quiet(self):
        for t in TRICKS:
            with self.subTest(t.id):
                self.assertEqual(fires(t.tricked), [t.fix] if t.fix else [])
                self.assertEqual(fires(t.plain), [])

    def test_only_the_known_false_alarm(self):
        alarms = [(e["Image"][-5:], fires(e)) for e in NORMAL if fires(e)]
        self.assertEqual(alarms, [("\u200f.exe", ["direction_control_in_program_name.yml"])])

    def test_translation_keeps_title_and_level(self):
        for path in RULES.glob("*.yml"):
            rule = translate(path)
            field, pattern = PATTERNS[path.name]
            self.assertEqual(rule["detection"]["selection"], {f"{field}|re": pattern})
            self.assertEqual(rule["logsource"], {"product": "sarab"})
            self.assertTrue(rule["metadata"]["title"])


class RawLogTests(unittest.TestCase):
    def test_sysmon_is_valid_xml_and_keeps_every_character(self):
        for t in TRICKS:
            for event in (t.plain, t.tricked):
                if event["product"] != "windows":
                    continue
                data = {d.get("Name"): d.text for d in ET.fromstring(sysmon(event)).iter(
                    "{http://schemas.microsoft.com/win/2004/08/events/event}Data")}
                self.assertEqual(data["CommandLine"], event["CommandLine"])
                self.assertEqual(data["Image"], event["Image"])

    def test_auditd_writes_unusual_arguments_as_hex(self):
        line = auditd({"CommandLine": "bash /tmp/\u2067a.sh"})
        self.assertIn('a0="bash"', line)
        self.assertIn("a1=" + "/tmp/\u2067a.sh".encode().hex().upper(), line)

    def test_apache_escapes_like_the_real_server(self):
        line = apache({"cs-method": "GET", "cs-uri-query": "/a", "cs-user-agent": 'x\u200c"\\y'})
        self.assertTrue(line.endswith('"x\\xe2\\x80\\x8c\\"\\\\y"'))
        self.assertTrue(line.isascii())

    def test_every_event_has_a_place(self):
        for t in TRICKS:
            location, line = raw(t.tricked)
            self.assertTrue(location and line)


if __name__ == "__main__":
    unittest.main()
