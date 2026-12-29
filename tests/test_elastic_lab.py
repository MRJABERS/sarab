"""The Elastic lab's own code. These tests do not need Elasticsearch or Docker."""
import importlib.util
import json
import re
import unittest
from pathlib import Path

from sarab.normal import NORMAL
from sarab.tricks import TRICKS

LAB = Path(__file__).resolve().parent.parent / "lab" / "elastic"


def load(name):
    """Loads a lab file by path: the Wazuh lab has modules with the same names."""
    spec = importlib.util.spec_from_file_location(f"elastic_{name}", LAB / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ecs = load("ecs")
queries = load("queries")
QUERY = re.compile(r'^any where (`?)([\w.\-]+)\1 regex (".*")$', re.S)


def value(doc, field):
    for part in field.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def fires(event):
    """The converted rules that match an event. Python's regex stands in for Elastic's: like
    Lucene it must match the whole value, and . matches any character."""
    doc = ecs.document(event)
    found = []
    for path in sorted(queries.RULES.glob("*.yml")):
        query, _ = queries.convert(path)
        field, pattern = QUERY.match(query).group(2), json.loads(QUERY.match(query).group(3), strict=False)
        text = value(doc, field)
        if isinstance(text, str) and re.fullmatch(pattern, text, re.S):
            found.append(path.name)
    return found


class ConvertTests(unittest.TestCase):
    def test_every_rule_converts_to_one_simple_query(self):
        # Before 29 Dec 2026 two rules could not be converted: \x1b and (?i) with wide letters
        for path in sorted(queries.RULES.glob("*.yml")):
            with self.subTest(path.name):
                query, error = queries.convert(path)
                self.assertIsNone(error)
                self.assertRegex(query, QUERY)

    def test_rules_use_ecs_field_names(self):
        for path in queries.RULES.glob("*.yml"):
            field = QUERY.match(queries.convert(path)[0]).group(2)
            self.assertIn(field, ("process.command_line", "process.executable", "user_agent.original", "url.original"))

    def test_each_trick_sets_off_its_own_rule_and_plain_versions_stay_quiet(self):
        for t in TRICKS:
            with self.subTest(t.id):
                self.assertEqual(fires(t.tricked), [t.fix] if t.fix else [])
                self.assertEqual(fires(t.plain), [])

    def test_only_the_known_false_alarm(self):
        alarms = [(e["Image"][-5:], fires(e)) for e in NORMAL if fires(e)]
        self.assertEqual(alarms, [("\u200f.exe", ["direction_control_in_program_name.yml"])])

    def test_empty_fields_get_types_elastic_rules_compare_with(self):
        self.assertEqual(queries.field_type("destination.ip"), "ip")
        self.assertEqual(queries.field_type("process.pid"), "long")
        self.assertEqual(queries.field_type("dns.question.name"), "keyword")


class EcsTests(unittest.TestCase):
    def test_hidden_characters_are_kept(self):
        for t in TRICKS:
            text = json.dumps(ecs.document(t.tricked), ensure_ascii=False)
            for field in t.tricked.values():
                for ch in str(field):
                    if ord(ch) > 127:
                        self.assertIn(ch, text, t.id)

    def test_windows_command_line_is_split_like_windows(self):
        self.assertEqual(ecs.windows_args('"C:\\a b\\x.exe" -enc  "q r" z'), ["C:\\a b\\x.exe", "-enc", "q r", "z"])

    def test_process_names_are_the_file_name(self):
        doc = ecs.document(TRICKS[0].tricked)
        self.assertEqual(doc["process"]["name"], doc["process"]["executable"].rsplit("\\", 1)[-1])
        self.assertEqual(doc["event"]["category"], ["process"])

    def test_web_events_split_path_and_query(self):
        doc = ecs.document({"product": None, "category": "webserver", "cs-method": "GET",
                            "cs-uri-query": "/search?q=1", "cs-user-agent": "x"})
        self.assertEqual((doc["url"]["path"], doc["url"]["query"]), ("/search", "q=1"))


if __name__ == "__main__":
    unittest.main()
