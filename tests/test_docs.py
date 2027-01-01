"""The checks reference in docs/checks.md is made from the code, and must match it."""
import contextlib
import importlib.util
import io
import re
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sarab.__main__ as program
from sarab import __version__
from sarab.advice import ADVICE

ROOT = Path(__file__).resolve().parent.parent
PAGES = [*(ROOT / name for name in ("README.md", "CHANGELOG.md", "SECURITY.md")), *(ROOT / "docs").glob("*.md"),
         *(ROOT / "integrations").rglob("*.md"),
         ROOT / "lab" / "wazuh" / "README.md", ROOT / "lab" / "elastic" / "README.md"]


def builder():
    spec = importlib.util.spec_from_file_location("build_docs", ROOT / "tools" / "build_docs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DocsTests(unittest.TestCase):
    def test_checks_page_is_up_to_date(self):
        page = (ROOT / "docs" / "checks.md").read_text(encoding="utf-8")
        self.assertEqual(page, builder().build(), "Run: python tools/build_docs.py")

    def test_every_check_is_listed(self):
        page = (ROOT / "docs" / "checks.md").read_text(encoding="utf-8")
        for check_id in ADVICE:
            self.assertIn(f"`{check_id}`", page)

    def test_every_link_leads_somewhere(self):
        count = 0
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for link in re.findall(r"\]\((?!https?://|mailto:)([^)\s]+)\)", text):
                name, _, part = link.partition("#")
                target = (page.parent / name).resolve() if name else page
                count += 1
                with self.subTest(page=page.name, link=link):
                    self.assertTrue(target.exists())
                    if part:
                        heads = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M)
                        self.assertIn(part, [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in heads])
        self.assertGreater(count, 30)

    def test_every_command_in_the_docs_works(self):
        """Each `sarab ...` line is read by the real command line, which refuses unknown commands and options."""
        found = set()
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for block in re.findall(r"^```\w*\n(.*?)^```", text, re.M | re.S):
                found |= {line.split(" sarab ", 1)[1] if " | sarab " in line else line[6:] for line in block.splitlines()
                          if line.startswith("sarab ") or " | sarab " in line}
            for command, rest in re.findall(r"`sarab ([a-z]+) ([^`]+)`", text):        # often only a part of a command
                with self.subTest(command + " " + rest), contextlib.redirect_stdout(io.StringIO()) as manual:
                    self.assertRaises(SystemExit, program.main, [command, "--help"])
                    for option in re.findall(r"--[a-z-]+", rest):
                        self.assertRegex(manual.getvalue(), option + r"\b")
        names = [n for n in vars(program) if n.startswith("cmd_")]
        for line in sorted(found):
            words = shlex.split(re.split(r"\s{3,}| > ", line)[0], posix=True)
            called = {n: mock.Mock(return_value=0) for n in names}
            with self.subTest(line), mock.patch.multiple(program, **called), \
                    mock.patch.object(program.config, "load", return_value=program.config.Config()), \
                    contextlib.redirect_stderr(io.StringIO()) as said:
                try:
                    code = program.main(words)
                except SystemExit as e:
                    self.fail(f"{e.code}: {said.getvalue()}")
                self.assertEqual((code, sum(m.call_count for m in called.values())), (0, 1))
        self.assertGreater(len(found), 25)

    def test_team_configuration_examples(self):
        page = (ROOT / "docs" / "teams.md").read_text(encoding="utf-8")
        company, team = re.findall(r"^```toml\n(.*?)^```", page, re.M | re.S)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, text in (("company", company), ("team", team)):
                path = root / name / "sarab.toml"
                path.parent.mkdir()
                path.write_text(text, encoding="utf-8")
            settings = program.config.load(root / "team" / "sarab.toml")
            self.assertEqual(settings.options["scan"]["fail_on"], "medium")
            self.assertEqual(len(settings.options["scan"]["allow"]), 2)
            self.assertEqual(settings.options["watch"]["heartbeat"], 300)

    def test_the_example_version_is_this_one(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"(?:sarab@v|rev: v)(\d+\.\d+\.\d+)", text)), {__version__})
        self.assertIn(f"\n## {__version__} (", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
