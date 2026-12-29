"""The checks reference in docs/checks.md is made from the code, and must match it."""
import importlib.util
import unittest
from pathlib import Path

from sarab.advice import ADVICE

ROOT = Path(__file__).resolve().parent.parent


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

    def test_links_between_docs_exist(self):
        for name in ("teams.md", "checks.md"):
            self.assertTrue((ROOT / "docs" / name).exists())
        self.assertIn("docs/teams.md", (ROOT / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
