"""Settings files: default options per command, and a team's own checks."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sarab import config
from sarab.__main__ import main
from sarab.checks import BY_ID, CHECKS, PLAIN

ONION = "a" * 56 + ".onion"
TOR = '''
[[check]]
id = "tor-address-test"
severity = "medium"
title = "Tor hidden service address"
why = "Traffic to .onion addresses goes through Tor."
pattern = '[a-z2-7]{56}\\.onion\\b'
todo = "Find which machine made the request."
technique = "T1090.003"
'''


def forget(check_id):
    """Undo a registered team check, so tests stay independent."""
    from sarab.advice import ADVICE
    config._TEAM.discard(check_id)
    for group in (CHECKS, PLAIN):
        group[:] = [c for c in group if c.id != check_id]
    BY_ID.pop(check_id, None)
    ADVICE.pop(check_id, None)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.log = self.root / "a.jsonl"
        self.log.write_text(json.dumps({"Url": f"http://{ONION}/x"}) + "\n" +
                            json.dumps({"Image": "C:\\invoice\u202efdp.exe"}) + "\n", encoding="utf-8")

    def tearDown(self):
        forget("tor-address-test")
        self.folder.cleanup()

    def file(self, text, name="sarab.toml"):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def run_sarab(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_clear_errors(self):
        cases = {"[scna]\n": "unknown section", "[scan]\nfail_on = 1\n": "unknown option fail_on",
                 "[scan]\nlimit = 'ten'\n": "limit must be a whole number", "[[check]]\nid = 'x'\n": "severity is needed",
                 TOR.replace("tor-address-test", "Bad Id"): "lowercase",
                 TOR.replace("tor-address-test", "override"): "already one of Sarab's checks",
                 TOR.replace("'[a-z2-7]{56}\\.onion\\b'", "'(unclosed'"): "not a valid regular expression",
                 TOR.replace('"T1090.003"', '"proxy"'): "technique must look like",
                 TOR + TOR: "used twice", "not toml = [": "not valid TOML"}
        for text, message in cases.items():
            with self.subTest(message):
                with self.assertRaises(config.ConfigError) as e:
                    config.load(self.file(text))
                self.assertIn(message, str(e.exception))

    def test_defaults_and_the_command_line_wins(self):
        settings = self.file('[scan]\nfail-on = "high"\nformat = "json"\n')
        status, out, _ = self.run_sarab("scan", str(self.log), "--config", settings)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out.splitlines()[0])["check"], "direction-in-program")
        status, out, _ = self.run_sarab("scan", str(self.log), "--config", settings, "--fail-on", "never",
                                        "--format", "text")
        self.assertEqual(status, 0)
        self.assertIn("records checked", out)

    def test_wrong_choice(self):
        status, _, err = self.run_sarab("scan", str(self.log), "--config", self.file('[scan]\nformat = "pdf"\n'))
        self.assertEqual(status, 2)
        self.assertIn("format must be one of", err)

    def test_team_check_runs_on_plain_text_in_every_output(self):
        settings = self.file(TOR)
        status, out, _ = self.run_sarab("scan", str(self.log), "--config", settings)
        self.assertIn("Tor hidden service address", out)
        self.assertIn("T1090.003", out)
        sarif = json.loads(self.run_sarab("scan", str(self.log), "--config", settings, "--format", "sarif")[1])
        rules = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
        self.assertIn("tor-address-test", rules)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"][rules.index("tor-address-test")]["helpUri"],
                         "https://attack.mitre.org/techniques/T1090/003/")

    def test_team_check_in_parallel_workers(self):
        second = self.root / "b.jsonl"
        second.write_text(self.log.read_text(encoding="utf-8"), encoding="utf-8")
        forget("tor-address-test")
        status, out, _ = self.run_sarab("scan", str(self.root), "--config", self.file(TOR), "--jobs", "2")
        self.assertEqual(out.count("Tor hidden service address"), 2)

    def test_allow_file_can_name_a_team_check(self):
        allow = self.file('[[allow]]\ncheck = "tor-address-test"\nreason = "our test relay"\nbroad = true\n', "allow.toml")
        status, out, err = self.run_sarab("scan", str(self.log), "--config", self.file(TOR), "--allow", allow)
        self.assertEqual(status, 0, err)
        self.assertNotIn("Tor hidden", out)

    def test_values_that_cannot_work(self):
        for text, message in {"[scan]\nlimit = 0\n": "limit must be at least 1", "[scan]\njobs = -1\n": "at least 0",
                              '[watch]\nencoding = "arabic-7"\n': "unknown encoding",
                              '[watch]\nallow-private = "yes"\n': "allow-private must be true or false",
                              "[scan]\nlimit = true\n": "limit must be a whole number",
                              "[scan]\nallow = 3\n": "allow must be text in quotes, or a list of texts",
                              "[scan]\nallow = [3]\n": "allow must be a list of texts"}.items():
            with self.subTest(text), self.assertRaisesRegex(config.ConfigError, message):
                config.load(self.file(text))
        self.assertEqual(config.load(self.file("[watch]\nallow-private = true\n")).options["watch"],
                         {"allow_private": True})

    def shared(self):
        """A company's settings, and those of a team in another folder that start from them."""
        (self.root / "company").mkdir()
        (self.root / "team").mkdir()
        self.file('[[allow]]\ncheck = "direction-in-program"\ntext = "invoice"\nreason = "a test"\n', "company/allow.toml")
        self.file('[[allow]]\ncheck = "tor-address-test"\ntext = "aaaa"\nreason = "our relay"\n', "team/allow.toml")
        self.file('[scan]\nfail-on = "low"\nlimit = 50\nallow = "allow.toml"\n[code]\nexclude = ["*.min.js"]\n'
                  '[watch]\nwebhook = "https://hooks.example.com/secret-part"\n' + TOR, "company/sarab.toml")
        return self.file('extends = "../company/sarab.toml"\n[scan]\nfail-on = "high"\nallow = "allow.toml"\n'
                         '[code]\nexclude = ["vendor/*", "*.min.js"]\n', "team/sarab.toml")

    def test_a_team_starts_from_the_company(self):
        settings = config.load(self.shared())
        self.assertEqual((settings.options["scan"]["fail_on"], settings.options["scan"]["limit"]), ("high", 50))
        self.assertEqual(settings.options["code"]["exclude"], ["*.min.js", "vendor/*"])
        self.assertEqual([Path(f).parent.name for f in settings.options["scan"]["allow"]], ["company", "team"])
        self.assertEqual([Path(f).parent.name for f in settings.files], ["company", "team"])
        self.assertEqual([c.id for c in settings.checks], ["tor-address-test"])

    def test_both_allow_files_are_used(self):
        settings = self.shared()
        status, out, err = self.run_sarab("scan", str(self.log), "--config", settings)
        self.assertEqual((status, err), (0, ""))
        self.assertIn("nothing suspicious (2 more allowed by ", out)
        status, out, _ = self.run_sarab("scan", str(self.log), "--config", settings, "--allow",
                                        str(self.root / "team/allow.toml"))
        self.assertEqual(status, 1)                             # the command line wins: one file only

    def test_a_team_can_change_a_check_of_the_company(self):
        self.shared()
        path = self.file('extends = "../company/sarab.toml"\n' + TOR.replace('"medium"', '"high"'), "team/own.toml")
        self.assertEqual([(c.id, c.severity) for c in config.load(path).checks], [("tor-address-test", "high")])

    def test_the_last_of_several_files_wins(self):
        self.file('[scan]\nlimit = 1\nfail-on = "low"\n', "one.toml")
        self.file("[scan]\nlimit = 2\n", "two.toml")
        settings = config.load(self.file('extends = ["one.toml", "two.toml"]\n'))
        self.assertEqual(settings.options["scan"], {"limit": 2, "fail_on": "low"})

    def test_clear_errors_when_files_extend_each_other(self):
        self.file('extends = "sarab.toml"\n', "other.toml")
        self.file("[scan]\nlimt = 3\n", "wrong.toml")
        for n in range(12):
            self.file(f'extends = "chain{n + 1}.toml"\n', f"chain{n}.toml")
        for text, message in {'extends = "other.toml"\n': "in a circle",
                              'extends = "sarab.toml"\n': "in a circle",
                              'extends = "missing.toml"\n': "Could not open the settings file",
                              'extends = "wrong.toml"\n': r"(?s)wrong\.toml, \[scan\]: unknown option limt.*named in extends, in .*sarab\.toml",
                              'extends = "chain0.toml"\n': "more than 10 settings files",
                              "extends = 3\n": "extends must be text",
                              'extends = [""]\n': "extends must be text",
                              '[scan]\nextends = "one.toml"\n': "at the top of the file",
                              'extends = "https://example.com/sarab.toml"\n': "not a web address"}.items():
            with self.subTest(text), self.assertRaisesRegex(config.ConfigError, message):
                config.load(self.file(text))

    def test_config_command_shows_where_each_part_comes_from(self):
        status, out, err = self.run_sarab("config", self.shared())
        self.assertEqual((status, err), (0, ""))
        self.assertRegex(out, r'fail-on = "high" +from .*team')
        self.assertRegex(out, r"limit = 50 +from .*company")
        self.assertRegex(out, r"exclude = .*from .*company.*, .*team")
        self.assertRegex(out, r"tor-address-test \(medium\) +from .*company")
        self.assertEqual(out.count("1 entries, 0 have ended"), 2)
        self.assertNotIn("secret-part", out)
        self.assertIn("not shown", out)

    def test_config_command_stops_a_pipeline(self):
        self.file('[[allow]]\ncheck = "override"\ntext = "abc"\nreason = "old"\nowner = "Huda"\nexpires = 2026-01-31\n', "ended.toml")
        self.file('[[allow]]\nchek = "override"\nreason = "typo"\n', "typo.toml")
        for text, code, message in (('[scan]\nallow = "ended.toml"\n', 1, r"ended on 2026-01-31.*Ask Huda"),
                                    ('[scan]\nallow = "typo.toml"\n', 2, "unknown key chek"),
                                    ('[scan]\nallow = "nowhere.toml"\n', 2, "Could not open the allow file"),
                                    ('[watch]\nformat = "html"\n', 2, r"sarab\.toml: format must be one of"),
                                    ("[scan]\nlimt = 3\n", 2, "unknown option limt")):
            with self.subTest(text):
                status, _, err = self.run_sarab("config", self.file(text))
                self.assertEqual(status, code)
                self.assertRegex(err, message)

    def test_code_exclude(self):
        src = self.root / "src"
        src.mkdir()
        (src / "app.min.js").write_text("x\u202e", encoding="utf-8")
        (src / "app.js").write_text("ok", encoding="utf-8")
        settings = self.file('[code]\nexclude = ["*.min.js"]\nfail-on = "high"\n')
        self.assertEqual(self.run_sarab("code", str(src), "--config", settings)[0], 0)
        self.assertEqual(self.run_sarab("code", str(src), "--fail-on", "high")[0], 1)
        self.assertEqual(self.run_sarab("code", str(src), "--exclude", "app.min.js", "--fail-on", "high")[0], 0)


if __name__ == "__main__":
    unittest.main()
