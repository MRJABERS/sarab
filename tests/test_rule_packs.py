"""The ready-made rule packs. Each query's pattern is run in the regex engine of its product (see
tools/check_packs.py) against Sarab's tricks, their variants, and harmless events in many languages."""
import hashlib
import io
import shutil
import sys
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path

from sarab import packs
from sarab.__main__ import main
from sarab.display import DIRECTION
from sarab.normal import NORMAL
from sarab.tricks import TRICKS

RULES = sorted(p.name for p in (Path(packs.__file__).with_name("rules")).glob("*.yml"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import check_packs  # noqa: E402


def fires(target, event):
    found = check_packs.run_re2 if check_packs.ENGINES[target] is check_packs.run_re2 else check_packs.run_python
    return [rule["file"] for rule in packs.load(target)["rules"] if "query" in rule
            and any(found(pattern, [text], whole) for field, pattern, whole in check_packs.parts(target, rule["query"])
                    if (text := check_packs.value(event, field)) is not None)]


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
                                   "qradar": []})

    def test_packs_were_built_from_the_rules_as_they_are_now(self):
        """After a rule is changed: python tools/build_rule_packs.py, for every pack."""
        for target in packs.targets():
            for rule in packs.load(target)["rules"]:
                text = (Path(packs.__file__).with_name("rules") / rule["file"]).read_text(encoding="utf-8")
                self.assertEqual(rule["rule_sha256"], hashlib.sha256(text.encode()).hexdigest(), rule["file"])

    def test_queries_can_be_copied_without_losing_hidden_characters(self):
        for target in ("defender", "sentinel-web", "cortex", "qradar", "splunk"):
            for rule in packs.load(target)["rules"]:
                self.assertTrue(rule.get("query", "").isascii(), f"{target} {rule['file']}")

    def test_splunk_reads_only_events_with_the_field(self):
        for rule in packs.load("splunk")["rules"]:
            self.assertRegex(rule["query"], r"^([\w-]+)=\*\n\| regex \1=")

    def test_every_query_has_a_form_its_product_reads(self):
        for target in packs.targets():
            for rule in packs.load(target)["rules"]:
                if "query" in rule:
                    self.assertEqual(check_packs.problems(target, rule["query"]), [], f"{target} {rule['file']}")

    def test_a_badly_written_query_is_refused(self):
        def query(target, file="wide_characters_in_web_address.yml"):
            return next(r["query"] for r in packs.load(target)["rules"] if r["file"] == file)
        agent = "hidden_character_in_user_agent.yml"
        broken = [
            ("splunk", query("splunk").replace("CommandLine=*", "*")),                     # reads every event
            ("splunk", query("splunk").replace("regex CommandLine", "regex Image")),       # two different fields
            ("splunk", query("splunk").replace("\\\\s", "\\s")),                           # one \ is lost
            ("defender", query("defender").replace("DeviceProcessEvents", "DeviceEvents")),
            ("defender", query("defender").replace("ProcessCommandLine", "CommandLine")),
            ("defender", query("defender")[:-1] + '" or 1 == 1'),
            ("sentinel-web", query("sentinel-web", agent).replace("_Im_WebSession()", "imWebSession")),
            ("cortex", query("cortex").replace("http", 'ht"tp').replace("[hH]", '["hH]')), # ends the text early
            ("cortex", query("cortex")[:-3] + '\\")'),                                     # \" is a quote, not the end
            ("qradar", query("qradar").replace("[^/", "[^'/")),                            # ' must be written twice
            ("qradar", query("qradar").replace("Command ", "CommandLine ")),
            ("elastic-eql", query("elastic-eql").replace("process.command_line", "process.args")),
            ("elastic-lucene", query("elastic-lucene").replace("\\/", "/")),               # / ends the pattern
            ("elastic-lucene", query("elastic-lucene")[:-1] + "a" * 1000 + "/"),           # Elasticsearch: at most 1000
            ("defender", query("defender").replace('regex "', 'regex "(?=a)')),            # RE2 has no lookahead
            ("splunk", query("splunk").replace('="', '="(a)\\\\1')),
        ]
        for target, text in broken:
            with self.subTest(target=target, query=ascii(text)):
                self.assertNotIn(text, [r.get("query") for r in packs.load(target)["rules"]])
                self.assertTrue(check_packs.problems(target, text))

    def test_qradar_finds_the_same_with_a_search_and_with_a_whole_match(self):
        """IBM's pages do not say which of the two MATCHES does."""
        for rule in packs.load("qradar")["rules"]:
            for _, pattern, _ in check_packs.parts("qradar", rule["query"]):
                self.assertRegex(pattern, r"(?s)^\^\(\?s:\.\*\)\(\?i?:.*\)\(\?s:\.\*\)\$$")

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


class WebLogTests(unittest.TestCase):
    """A web server's log can hold one character in three ways: as it is, as %E2%80%AE and as \\xe2\\x80\\xae."""
    WEB = ["elastic-eql", "elastic-lucene", "qradar", "sentinel-web", "splunk"]

    @staticmethod
    def forms(c):
        return c, urllib.parse.quote(c), "".join(f"\\x{b:02x}" for b in c.encode())

    def found(self, field, text):
        event = {"cs-user-agent": "Mozilla/5.0", "c-uri": "https://example.com/", field: text}
        return {t: fires(t, event) for t in self.WEB}

    def test_reversing_character_in_an_address(self):
        for c in "\u202d\u202e":
            for form in (*self.forms(c), urllib.parse.quote(c).lower(), self.forms(c)[2].replace("xe2", "xE2")):
                self.assertEqual(self.found("c-uri", f"https://example.com/a{form}fdp.exe"),
                                 dict.fromkeys(self.WEB, ["coded_direction_control_in_web_address.yml"]), ascii(form))

    def test_normal_arabic_and_persian_addresses(self):
        for word in ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u200f\u0633\u0631\u0627\u0628", "\u20ac", "caf\u00e9"):
            for form in self.forms(word):
                self.assertEqual(self.found("c-uri", f"https://example.com/{form}"), dict.fromkeys(self.WEB, []), ascii(form))

    def test_every_hidden_character_in_a_browser_name(self):
        for c in "\u00ad\u200b\u200c\u200d\u2060\ufeff" + DIRECTION:
            for form in (c, self.forms(c)[2]):
                self.assertEqual(self.found("cs-user-agent", f"sql{form}map/1.7"),
                                 dict.fromkeys(self.WEB, ["hidden_character_in_user_agent.yml"]), ascii(form))


class EngineTests(unittest.TestCase):
    """Every pack in its product's kind of regex engine, on thousands of tricks and harmless events."""

    @classmethod
    def setUpClass(cls):
        cls.events = check_packs.events()

    def check(self, *targets):
        for target in targets:
            r = check_packs.check(target, self.events)
            self.assertEqual(r["missed"], [], target)
            self.assertEqual(r["alarms"], [], target)
            self.assertGreater(r["wanted"], 600)
            self.assertGreater(r["harmless"], 3800)

    def test_microsoft_and_cortex_in_re2(self):
        self.check("defender", "sentinel-web", "cortex")

    @unittest.skipUnless(shutil.which("java"), "needs Java")
    def test_qradar_in_java(self):
        self.check("qradar")

    @unittest.skipUnless(check_packs.grep(), "needs GNU grep")
    def test_splunk_in_pcre(self):
        self.check("splunk")

    def test_elastic_on_the_whole_value(self):
        self.check("elastic-eql", "elastic-lucene")

    def test_the_check_notices_a_broken_pack(self):
        broken = check_packs.check("defender", self.events[:40], engine=lambda pattern, texts, whole: set())
        self.assertTrue(broken["missed"])
        loud = check_packs.check("defender", [e for e in self.events if e[0] == "normal"], engine=lambda pattern, texts, whole: set(texts))
        self.assertTrue(loud["alarms"])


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
        self.assertEqual(len(files), 14)
        self.assertTrue(all(f.endswith(".aql") for f in files))

    def test_unknown_pack(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["rules", "--to", "nothing"]), 2)


if __name__ == "__main__":
    unittest.main()
