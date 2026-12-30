"""The ready-made rule packs. Each query's pattern is run with Python against Sarab's events.
Splunk, KQL and QRadar look for the pattern anywhere in the value; Elastic needs the whole value."""
import io
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sarab import packs
from sarab.__main__ import main
from sarab.normal import NORMAL
from sarab.tricks import TRICKS

RULES = sorted(p.name for p in (Path(packs.__file__).with_name("rules")).glob("*.yml"))
# Query field -> Sarab's field. "Process Name" is the file name of Image.
FIELD = {"CommandLine": "CommandLine", "ProcessCommandLine": "CommandLine", "Command": "CommandLine",
         "process.command_line": "CommandLine", "Image": "Image", "FolderPath": "Image", "Process Path": "Image",
         "action_process_image_command_line": "CommandLine", "action_process_image_path": "Image",
         "process.executable": "Image", "Process Name": "Image:name",
         "http_user_agent": "agent", "HttpUserAgent": "agent", "User Agent": "agent", "user_agent.original": "agent",
         "cs-user-agent": "agent", "url": "uri", "Url": "uri", "url.original": "uri"}
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def unquote(text):
    return re.sub(r"\\(.)", r"\1", text)


def parts(target, query):
    """[(field, pattern, whole value)] from one query."""
    if target == "splunk":
        m = re.search(r'\| regex (\S+)=' + QUOTED.pattern + r'$', query)
        return [(m[1], unquote(m[2]), False)]
    if target in ("defender", "sentinel-web"):
        m = re.search(r'where (\S+) matches regex ' + QUOTED.pattern + r'$', query)
        return [(m[1], unquote(m[2]), False)]
    if target == "cortex":
        m = re.search(r'(\w+) ~= "([^"]*)"\)$', query, re.S)               # taken as it is: XQL has no escapes here
        return [(m[1], m[2], False)]
    if target == "qradar":
        return [(f.strip('"'), p.replace("''", "'"), False)
                for f, p in re.findall(r"(\"[^\"]+\"|\w+) MATCHES '((?:[^']|'')*)'", query)]
    if target == "elastic-eql":
        m = re.match(r'^any where `?([\w.\-]+)`? regex ' + QUOTED.pattern + r'$', query, re.S)
        return [(m[1], unquote(m[2]), True)]
    m = re.match(r'^([\w.\-]+):/(.*)/$', query, re.S)                     # elastic-lucene
    return [(m[1], m[2].replace("\\/", "/"), True)]


def value(event, field):
    name = FIELD[field]
    if name == "agent":
        return event.get("cs-user-agent", event.get("c-useragent"))
    if name == "uri":
        return event.get("c-uri", event.get("cs-uri-query"))
    if name == "Image:name":
        return event.get("Image", "").replace("/", "\\").rsplit("\\", 1)[-1] or None
    return event.get(name)


def fires(target, event):
    found = []
    for rule in packs.load(target)["rules"]:
        for field, pattern, whole in parts(target, rule.get("query", "")) if "query" in rule else []:
            text = value(event, field)
            if text is not None and (re.fullmatch if whole else re.search)(pattern, text, re.S):
                found.append(rule["file"])
                break
    return found


class PackTests(unittest.TestCase):
    def test_every_pack_has_every_rule(self):
        self.assertEqual(packs.targets(),
                         ["cortex", "defender", "elastic-eql", "elastic-lucene", "qradar", "sentinel-web", "splunk"])
        for target in packs.targets():
            files = [r["file"] for r in packs.load(target)["rules"]]
            web = ["coded_direction_control_in_web_address.yml", "hidden_character_in_user_agent.yml"]
            expected = web if target == "sentinel-web" else RULES
            self.assertEqual(files, expected, target)

    def test_known_gaps_only(self):
        missing = {t: [r["file"] for r in packs.load(t)["rules"] if "query" not in r] for t in packs.targets()}
        web = ["coded_direction_control_in_web_address.yml", "hidden_character_in_user_agent.yml"]
        self.assertEqual(missing, {"cortex": web, "defender": web,
                                   "elastic-eql": [], "elastic-lucene": [], "sentinel-web": [], "splunk": [],
                                   "qradar": ["coded_direction_control_in_web_address.yml"]})

    def test_patterns_work_in_re2_and_java(self):
        # Sentinel uses RE2: no lookarounds or back references
        for target in packs.targets():
            for rule in packs.load(target)["rules"]:
                for _, pattern, _ in parts(target, rule.get("query", "")) if "query" in rule else []:
                    for unsupported in ("(?=", "(?!", "(?<", "\\1"):
                        self.assertNotIn(unsupported, pattern, f"{target} {rule['file']}")

    def test_each_trick_sets_off_its_own_rule_and_plain_versions_stay_quiet(self):
        for target in packs.targets():
            have = {r["file"] for r in packs.load(target)["rules"] if "query" in r}
            for t in TRICKS:
                with self.subTest(target=target, trick=t.id):
                    self.assertEqual(fires(target, t.tricked), [t.fix] if t.fix in have else [])
                    self.assertEqual(fires(target, t.plain), [])

    def test_only_the_known_false_alarm(self):
        for target in packs.targets():
            alarms = [fires(target, e) for e in NORMAL if fires(target, e)]
            expected = [] if target == "sentinel-web" else [["direction_control_in_program_name.yml"]]
            self.assertEqual(alarms, expected, target)


class CommandTests(unittest.TestCase):
    def run_sarab(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(list(args))
        return code, out.getvalue()

    def test_lists_packs(self):
        code, out = self.run_sarab("rules")
        self.assertEqual(code, 0)
        self.assertIn("splunk", out)
        self.assertIn("14 of 14", out)

    def test_prints_a_pack_with_titles(self):
        code, out = self.run_sarab("rules", "--to", "defender")
        self.assertEqual(code, 0)
        self.assertIn("// Arabic Digit Inside A Latin Word", out)
        self.assertIn("DeviceProcessEvents", out)
        self.assertIn("// Not converted", out)

    def test_writes_one_file_per_rule(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _ = self.run_sarab("rules", "--to", "qradar", "--out", folder)
            files = sorted(p.name for p in Path(folder).iterdir())
        self.assertEqual(code, 0)
        self.assertEqual(len(files), 13)
        self.assertTrue(all(f.endswith(".aql") for f in files))

    def test_unknown_pack(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["rules", "--to", "nothing"]), 2)


if __name__ == "__main__":
    unittest.main()
