"""The Python version Sarab promises must be one that all its packages support."""
import re
import tomllib
import unittest
from importlib.metadata import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def oldest(text):
    return int(re.search(r">=\s*3\.(\d+)", text).group(1))


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.promised = oldest(self.project["requires-python"])

    def test_packages_support_the_promised_python(self):
        for line in self.project["dependencies"]:
            name = re.match(r"[\w.-]+", line).group()
            with self.subTest(name):
                self.assertLessEqual(oldest(metadata(name)["Requires-Python"]), self.promised)

    def test_readme_and_automatic_tests_agree(self):
        self.assertIn(f"3.{self.promised} or newer", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn(f'python: ["3.{self.promised}"', (ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
