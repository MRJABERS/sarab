"""What the page and the HTML report may run, and the view that shows every character."""
import base64
import hashlib
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sarab import csp, web
from sarab.__main__ import main
from sarab.display import cells, moved, on_screen

NAME = "invoice\u202efdp.exe"


class PolicyTests(unittest.TestCase):
    def test_hash_is_the_one_a_browser_computes(self):
        wanted = base64.b64encode(hashlib.sha256(b"\na\nb\n").digest()).decode()
        for end in ("\n", "\r\n", "\r"):
            self.assertEqual(csp.hashes("<p><style>\na\nb\n</style>".replace("\n", end), "style"), f"'sha256-{wanted}'")
        self.assertEqual(csp.hashes("<p>", "script"), "'none'")

    def test_page_runs_only_its_own_script(self):
        policy = web.HEADERS["Content-Security-Policy"]
        self.assertNotIn("unsafe", policy)
        self.assertEqual(policy.count("sha256-"), 2)
        for part in ("default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "trusted-types 'none'"):
            self.assertIn(part, policy)

    def test_page_has_nothing_the_policy_would_block(self):
        html = web.PAGE.read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"<script", html)), 1)
        self.assertNotRegex(html, r"<[^>]+\s(style|on\w+)=")
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "setAttribute(\"style"):
            self.assertNotIn(risky, html)

    def test_both_languages_have_the_same_texts(self):
        script = web.PAGE.read_text(encoding="utf-8")
        english, arabic = script[script.index(" en: {"):script.index(" ar: {")], script[script.index(" ar: {"):]
        keys = [set(re.findall(r'[{,]\s*(\w+):"', part[:part.index("\n};") if "\n};" in part else None]))
                for part in (english, arabic)]
        self.assertEqual(*keys)

    def test_report_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.jsonl")
            log.write_text(json.dumps({"Image": f"C:\\<b>{NAME}"}) + "\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out:
                main(["scan", str(log), "--format", "html"])
        page = out.getvalue()
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page)[1]
        self.assertNotIn("unsafe", policy)
        self.assertIn(csp.hashes(page, "style"), policy)
        self.assertNotIn("<b>invoice", page)
        self.assertNotRegex(page, r"<[^>]+\sstyle=")
        self.assertIn('<span class="odd"><b></b><small>202E</small></span>', page)
        self.assertIn('<span class="moved"><b>x</b><small>0078</small></span>', page)


class CharacterTests(unittest.TestCase):
    def test_moved(self):
        self.assertEqual(on_screen(NAME), "invoiceexe.pdf")
        self.assertEqual(moved(NAME), [7, 8, 9, 11, 12, 13])
        self.assertEqual(moved("plain.exe"), [])
        self.assertEqual(moved("a\u200bb"), [])                         # hidden, but nothing changes places

    def test_cells(self):
        stored, drawn = cells("p\u0430\u200bd \x1b")
        self.assertEqual(stored, [("p", "0070", False), ("\u0430", "0430", True), ("", "200B", True),
                                  ("d", "0064", False), ("", "0020", False), ("", "001B", True)])
        self.assertEqual([c for c, _, _ in drawn][:3], ["p", "\u0430", "d"])
        self.assertEqual(len(cells("a" * 5000)[0]), 200)

    def test_nothing_that_controls_the_screen_gets_through(self):
        nasty = "".join(map(chr, [*range(0x20), *range(0x7F, 0xA1), 0xAD, 0x61C, *range(0x2000, 0x2070), 0x2800, 0x3164,
                                  0xFEFF, 0xD800, 0xE0041, 0xFE0F]))
        for start in range(0, len(nasty), 150):
            for row in cells(nasty[start:start + 150]):
                for ch, code, _ in row:
                    self.assertTrue(ch == "" or ch.isprintable(), code)


if __name__ == "__main__":
    unittest.main()
