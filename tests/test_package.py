"""The Python version Sarab promises must be one that all its packages support."""
import io
import re
import tokenize
import tomllib
import unittest
from importlib.metadata import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def oldest(text):
    return int(re.search(r">=\s*3\.(\d+)", text).group(1))


def too_new(source):
    """Lines with f-strings that only Python 3.12 and newer can read."""
    lines, open_quotes, rows = set(), [], source.splitlines()
    for t in tokenize.generate_tokens(io.StringIO(source).readline):
        name = tokenize.tok_name[t.type]
        if name == "FSTRING_START":
            quote = t.string.lstrip("rRbBfF")
            if any(q in quote for q, _ in open_quotes):         # the same quote used again inside
                lines.add(t.start[0])
            open_quotes.append([quote, 0])
        elif name == "FSTRING_END":
            open_quotes.pop()
        elif open_quotes and name == "OP" and t.string in "{}":
            open_quotes[-1][1] += 1 if t.string == "{" else -1
        if open_quotes and open_quotes[-1][1] and name != "FSTRING_MIDDLE":
            quote = open_quotes[-1][0]
            text = t.string if name != "FSTRING_START" else ""
            if "\\" in text or quote in text or name == "COMMENT" or (name == "NL" and len(quote) == 1):
                lines.add(t.start[0])
        if len(open_quotes) > 1 and name == "FSTRING_MIDDLE":
            row = rows[t.start[0] - 1] if t.start[0] == t.end[0] else t.string
            if "\\" in row[t.start[1]:t.end[1]] or any(q in t.string for q, _ in open_quotes[:-1]):
                lines.add(t.start[0])
    return sorted(lines)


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
        workflow = (ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8")
        self.assertIn(f'python: ["3.{self.promised}"', workflow)

    @unittest.skipUnless(hasattr(tokenize, "FSTRING_START"), "older Python finds these by itself")
    def test_code_can_be_read_by_the_promised_python(self):
        for bad in (r"""f"{x.replace('\u0590', '')}" """, """f"{d["a"]}" """, """f"{x!r}{f"{y}"}" """, r"""f"{f'\n{y}'}" """):
            self.assertEqual(too_new(bad), [1], bad)
        for fine in (r"""f"\n{x['a']:>{w}}{{\t" """, """f'''{d["a"]}{f"{y}"}''' """, r"""f"{x}" + '\n' """):
            self.assertEqual(too_new(fine), [], fine)
        if self.promised < 12:
            for path in [*ROOT.glob("sarab/*.py"), *ROOT.glob("tests/*.py")]:
                with self.subTest(path.name):
                    self.assertEqual(too_new(path.read_text(encoding="utf-8")), [])


if __name__ == "__main__":
    unittest.main()


class DocumentTests(unittest.TestCase):
    def test_links_in_documents_point_to_real_files(self):
        for doc in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "lab/wazuh/README.md"):
            text = (ROOT / doc).read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)#]+)\)", text):
                if "://" in target:
                    continue
                with self.subTest(doc=doc, link=target):
                    self.assertTrue((ROOT / doc).parent.joinpath(target).exists())
