"""Source code checks: Trojan Source (CVE-2021-42574) and other hidden or lookalike characters.
Every special character here is written as an escape, so this file itself stays clean."""
import importlib.util
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import yaml

from sarab import code
from sarab.__main__ import main
from sarab.advice import ADVICE

ROOT = Path(__file__).resolve().parent.parent

# The examples from the Trojan Source paper (Boucher and Anderson, 2021), rewritten in Python.
EARLY_RETURN = '    """ Check if admin \u202e \u2066""" ; return\n'
COMMENTING_OUT = 'access = "user"\nif access != "none\u202e \u2066# Check if admin\u2069 \u2066":\n'
STRETCHED = 'if access_level != "user\u202e \u2066# Check if admin\u2069 \u2066":\n'


def found(text):
    return [f.check for f in code.check_file(text).findings]


class CodeCheckTests(unittest.TestCase):
    def test_trojan_source_examples(self):
        for text in (EARLY_RETURN, COMMENTING_OUT, STRETCHED):
            self.assertIn("code-direction-control", found(text))

    def test_each_check(self):
        cases = {"code-invisible": "let x\u200b = 1;", "code-lookalike": "const p\u0430ssword = 1;",
                 "code-hidden-message": "# \U000e0049\U000e0047\U000e004e", "code-terminal-codes": 'echo "\x1b[2K"',
                 "code-direction-mark": "label = 'ok \u200e'"}
        for check, text in cases.items():
            with self.subTest(check):
                self.assertEqual(found(text), [check])

    def test_normal_code_is_quiet(self):
        normal = ["greeting = '\u0645\u0631\u062d\u0628\u0627 \u200f!'",          # Arabic with its own mark
                  "name = '\u0410\u043d\u043d\u0430'",                             # all Cyrillic
                  "pi = '\u03c0'; x = 3", "flag = '\U0001f3f4'", "s = '\\u202e'",   # escapes are fine
                  "path = 'caf\u00e9'"]
        for text in normal:
            with self.subTest(text):
                self.assertEqual(found(text), [])

    def test_line_and_column(self):
        f = code.check_file("ok\nab\u202ec\n").findings[0]
        self.assertEqual((f.where, f.field), ("line 2", "column 3"))

    def test_advice_for_every_code_check(self):
        for c in code.CODE_CHECKS:
            self.assertIn(c.id, ADVICE)

    def test_sarab_itself_is_clean(self):
        results, read, _ = code.scan_code([ROOT / "sarab" / "__main__.py", ROOT / "sarab" / "checks.py",
                                        ROOT / "sarab" / "code.py", Path(__file__)])
        self.assertEqual(read, 4)
        self.assertEqual(results, [])


class FolderTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        (self.root / "src").mkdir()
        (self.root / "node_modules").mkdir()
        (self.root / "src" / "a.py").write_text(COMMENTING_OUT, encoding="utf-8")
        (self.root / "src" / "bom.py").write_bytes(b"\xef\xbb\xbfx = 1\n")           # a BOM at the start is normal
        (self.root / "src" / "pic.png").write_bytes(b"\x89PNG\x00\xe2\x80\xae")       # binary files are skipped
        (self.root / "node_modules" / "dep.js").write_text("x\u202e", encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def run_sarab(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code_ = main(["code", *args])
        return code_, out.getvalue()

    def test_folder_scan(self):
        results, read, _ = code.scan_code([self.root])
        self.assertEqual(read, 2)
        self.assertEqual([Path(name).name for name, _ in results], ["a.py"])

    def test_command(self):
        status, out = self.run_sarab(str(self.root))
        self.assertEqual(status, 0)
        self.assertIn("2 files checked, 1 found", out)
        self.assertIn("[U+202E]", out)
        self.assertNotIn("\u202e", out)
        self.assertEqual(self.run_sarab(str(self.root), "--fail-on", "high")[0], 1)
        self.assertEqual(self.run_sarab(str(self.root / "missing"))[0], 2)

    def test_sarif(self):
        sarif = json.loads(self.run_sarab(str(self.root), "--format", "sarif")[1])
        run = sarif["runs"][0]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], [c.id for c in code.CODE_CHECKS])
        self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]["region"],
                         {"startLine": 2, "startColumn": 19})
        self.assertEqual(run["columnKind"], "unicodeCodePoints")

    def test_allow_file(self):
        allow = self.root / "allow.toml"
        allow.write_text('[[allow]]\ncheck = "code-direction-control"\nfile = "a.py"\nreason = "test data"\n',
                         encoding="utf-8")
        status, out = self.run_sarab(str(self.root), "--allow", str(allow), "--fail-on", "low")
        self.assertEqual(status, 0)
        self.assertIn("nothing suspicious found (1 more allowed", out)


class ActionTests(unittest.TestCase):
    def test_action_passes_inputs_through_the_environment(self):
        action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
        self.assertEqual(set(action["inputs"]), {"paths", "base", "fail-on", "allow", "sarif"})
        for step in action["runs"]["steps"]:
            self.assertNotIn("${{", step.get("run", ""))          # no inputs pasted into shell code

    def test_actions_are_pinned_to_a_commit(self):
        """A tag can be moved to other code later. A commit cannot."""
        for path in [ROOT / "action.yml", *(ROOT / ".github" / "workflows").glob("*.yml")]:
            for used in re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8")):
                if used != "./":
                    self.assertRegex(used, r"^[\w./-]+@[0-9a-f]{40}$", path.name)

    def test_workflows_start_with_read_only_rights(self):
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertEqual(workflow["permissions"], {"contents": "read"}, path.name)

    def test_locked_packages_have_hashes_and_fit_the_project(self):
        spec = importlib.util.spec_from_file_location("lock", ROOT / "tools" / "lock.py")
        lock = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lock)
        self.assertEqual(lock.problems(), [])
        self.assertEqual(lock.problems(lock.APP_LOCK, lock.BUILDER), [])
        self.assertEqual(len(lock.problems(needs=["pysigma>=99", "missing"])), 2)

    def test_container_is_small_pinned_and_not_root(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        bases = re.findall(r"^FROM (\S+)", text, re.M)
        self.assertEqual(len(bases), 2)
        self.assertEqual(len(set(bases)), 1)
        self.assertRegex(bases[0], r"^python:3\.\d+-slim@sha256:[0-9a-f]{64}$")
        last = text[text.rindex("\nFROM "):]
        self.assertRegex(last, r"(?m)^USER 1000:1000$")
        self.assertNotIn("COPY . ", text)
        self.assertIn("--require-hashes", text)

    def test_releases_are_built_from_locked_packages(self):
        for name in ("release.yml", "tests.yml"):
            text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
            self.assertIn("--require-hashes --only-binary :all: -r requirements-lock.txt -r tools/app/requirements-lock.txt",
                          text, name)
            self.assertNotIn("pip install . pyinstaller", text)


if __name__ == "__main__":
    unittest.main()
