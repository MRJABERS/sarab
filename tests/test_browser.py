"""The page in a real browser: what it draws, the keyboard, Arabic, small screens, and the report on paper.
Needs Chrome or Edge. On GitHub it must be there (SARAB_BROWSER=1); elsewhere the tests are skipped without it."""
import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path

from sarab import output
from sarab.readers import read
from sarab.scan import scan
from sarab.web import make_server
from tests import browser

HOSTILE = [
    {"Image": "C:\\x\\invoice\u202efdp.exe", "User": "<img src=x onerror=window.bad=1>",
     "CommandLine": "</code><script>window.bad=1</script>\u200b<b id=fromlog>", "Computer": "{n}{s}"},
    {"Image": "C:\\\u0627\u0644\u062a\u0642\u0627\u0631\u064a\u0631\\\u062a\u0642\u0631\u064a\u0631\u202efdp.exe",
     "User": "\u0647\u062f\u0649"},
    {"CommandLine": "ping \u202e" + "very-long-word" * 60, "User": "javascript:alert(1)"},
    {"msg": "\x1b]8;;http://evil.example/\x07click\x1b[2K", "User": "a"},
]
VISIBLE = """[...document.querySelectorAll('button,a,input,textarea,summary')].filter(e => e.checkVisibility()
  && !e.closest('#report') && e.id !== 'file')"""
CONTRAST = """(() => { const s = getComputedStyle(document.documentElement), c = n => { const h = s.getPropertyValue(n).trim()
    .slice(1), l = [0, 2, 4].map(i => parseInt(h.slice(i, i + 2), 16) / 255).map(v => v <= .04045 ? v / 12.92 :
    ((v + .055) / 1.055) ** 2.4); return .2126 * l[0] + .7152 * l[1] + .0722 * l[2]; };
  const out = {}; const pairs = [['--on', '--accent']];
  for (const a of ['--ink', '--soft', '--accent', '--high', '--medium', '--low', '--good']) for (const b of ['--bg', '--card',
    '--sunk']) pairs.push([a, b]);
  for (const [a, b] of pairs) { const x = c(a), y = c(b); out[a + b] = (Math.max(x, y) + .05) / (Math.min(x, y) + .05); }
  return out; })()"""


@unittest.skipUnless(browser.find() or os.environ.get("SARAB_BROWSER"), "needs Chrome or Edge")
class PageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.log = Path(folder.name, "hostile.jsonl")
        cls.log.write_text("\n".join(map(json.dumps, HOSTILE)), encoding="utf-8")
        cls.server = make_server()
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.home = f"http://127.0.0.1:{cls.server.server_port}/"
        cls.b = browser.Browser()
        cls.addClassCleanup(cls.b.close)

    def scan(self, **options):
        self.b.open(self.home, **options)
        self.b.choose_file("#file", self.log)
        self.b.wait("document.querySelectorAll('article').length > 2")
        self.b.run("document.querySelectorAll('article details').forEach(d => { d.open = true })")
        self.b.wait("document.querySelectorAll('.body').length === document.querySelectorAll('article').length")
        self.b.run("document.querySelectorAll('.steps,.next').forEach(d => { d.open = true })")
        self.b.wait("document.querySelectorAll('.steps .cells').length === 2 * document.querySelectorAll('.steps').length")

    def quiet(self):
        wrong, asked = self.b.problems()
        self.assertEqual(wrong, [])
        self.assertEqual([url for url in asked if not url.startswith(self.home)], [])

    def test_text_from_a_log_stays_text(self):
        self.scan()
        self.assertEqual(self.b.run("[typeof bad, document.querySelectorAll('img,#fromlog,iframe,object').length, "
                                    "document.scripts.length]"), ["undefined", 0, 1])
        text = self.b.run("document.querySelector('#list').textContent")
        self.assertIn("<img src=x onerror=window.bad=1>", text)
        self.assertIn("{n}{s}", text)
        self.assertEqual(self.b.run("[...document.querySelectorAll('#list a')].filter(a => !a.href.startsWith('https://') "
                                    "|| a.rel !== 'noopener noreferrer').length"), 0)
        self.quiet()

    def test_next_steps_and_searches(self):
        self.scan()
        text = self.b.run("document.querySelector('.next').textContent")
        self.assertRegex(text, "SF-[0-9a-f]{16}.*SI-[0-9a-f]{16}")
        for part in ("Contain", "Verify", "matches regex", "any where", "index=*"):
            self.assertIn(part, text)
        self.assertEqual(self.b.run("document.querySelectorAll('.next').length"),
                         self.b.run("document.querySelectorAll('article').length"))

    def test_the_policy_stops_a_script_that_gets_in_anyway(self):
        self.b.open(self.home)
        for script in ("document.createElement('script').textContent = 'window.bad = 1'",
                       "document.createElement('div').innerHTML = '<img src=x onerror=window.bad=1>'"):
            with self.assertRaisesRegex(RuntimeError, "requires 'Trusted"):
                self.b.run(script)
        self.b.run("""{ const s = document.createElement('script'); s.append('window.bad = 1'); document.body.append(s);
                     const i = document.createElement('img'); i.src = 'https://evil.example/x'; document.body.append(i) }""")
        self.assertEqual(self.b.run("new Promise(r => setTimeout(() => r(typeof bad), 200))"), "undefined")
        self.assertTrue(self.b.problems()[0])           # so quiet() does see what is blocked

    def test_stored_and_drawn_characters(self):
        """What the log stores beside what a person sees, one character at a time."""
        self.scan()
        rows = self.b.run("""[...document.querySelectorAll('.steps')].slice(0, 1).flatMap(d => [...d.querySelectorAll('.cells')]
            .map(c => [...c.children].map(s => [s.querySelector('b').textContent, s.querySelector('small').textContent,
                                                s.className])))""")
        stored, drawn = rows
        self.assertEqual(stored[:2], [["C", "0043", ""], [":", "003A", ""]])
        self.assertIn(["", "202E", "odd"], stored)      # never the character itself, only its number
        self.assertEqual("".join(c[0] for c in drawn), "C:\\x\\invoiceexe.pdf")
        self.assertEqual("".join(c[0] for c in drawn if c[2] == "moved"), "exepdf")     # the dot stays where it was
        self.assertFalse(re.search("[\u202a-\u202e\u2066-\u2069\x1b]", self.b.run(
            "[...document.querySelectorAll('.cells, .compare code:last-child, summary code')].map(e => e.textContent).join()")))

    def test_only_with_the_keyboard(self):
        self.b.open(self.home)
        where = "document.activeElement.id || document.activeElement.tagName"
        seen = []
        for _ in range(8):
            self.b.key("Tab")
            seen.append(self.b.run(where))
            self.assertNotEqual(self.b.run("getComputedStyle(document.activeElement.id === 'file' ? "
                                           "document.querySelector('#drop') : document.activeElement).outlineStyle"), "none")
            if seen[-1] == "example":
                break
        self.assertEqual(seen, ["lang", "file", "line", "check", "example"])
        self.b.key("Enter")
        self.b.wait("document.querySelectorAll('article').length > 0")
        self.assertEqual(self.b.run(where), "status")   # a screen reader says how many were found
        while self.b.run(where) != "SUMMARY":
            self.b.key("Tab")
        before = self.b.run("document.activeElement.parentElement.open")
        self.b.key("Enter")
        self.assertEqual(self.b.run("document.activeElement.parentElement.open"), not before)
        while self.b.run(where) != "print":
            self.b.key("Tab", shift=True)
        self.b.key("Enter")
        self.assertTrue(self.b.run("document.querySelector('#export').open"))
        for _ in range(30):                             # Tab stays inside the window that is open
            self.b.key("Tab")
            self.assertTrue(self.b.run("document.activeElement === document.body || "
                                       "!!document.activeElement.closest('#export')"))
        self.b.key("Escape")
        self.assertFalse(self.b.run("document.querySelector('#export').open"))
        self.assertEqual(self.b.run(where), "print")
        self.quiet()

    def test_every_control_has_a_name(self):
        self.scan()
        self.assertEqual(self.b.run(f"""{VISIBLE}.filter(e => !(e.textContent.trim() || e.getAttribute('aria-label')
            || e.labels && e.labels.length)).map(e => e.outerHTML)"""), [])

    def test_nothing_is_wider_than_the_screen(self):
        for width in (1280, 768, 360):
            self.scan(width=width)
            for language in ("en", "ar"):
                with self.subTest(width=width, language=language):
                    self.assertEqual(self.b.run("[document.documentElement.lang, document.documentElement.dir]"),
                                     [language, "rtl" if language == "ar" else "ltr"])
                    self.b.run("document.querySelectorAll('article details').forEach(d => { d.open = true })")
                    self.b.wait("document.querySelectorAll('.body').length > 2")
                    self.assertLessEqual(self.b.run("document.documentElement.scrollWidth"), width)
                    self.assertEqual(self.b.run(f"""{VISIBLE}.filter(e => {{ const r = e.getBoundingClientRect();
                        return r.left < -1 || r.right > innerWidth + 1 }}).map(e => e.outerHTML.slice(0, 200))"""), [])
                self.b.run("document.querySelector('#lang').click()")
            self.quiet()

    def test_details_keep_the_stored_order(self):
        """An Arabic path is drawn part by part in its stored order, in the details as in the box above them."""
        folder, report = "\u0627\u0644\u062a\u0642\u0627\u0631\u064a\u0631", "\u062a\u0642\u0631\u064a\u0631"
        for language in ("en", "ar"):
            self.scan()
            if language == "ar":
                self.b.run("document.querySelector('#lang').click()")
            drawn = self.b.run("""(() => { const all = [...document.querySelectorAll('article')].find(a =>
                a.textContent.includes('%s')); const walk = document.createTreeWalker([...all.querySelectorAll('dd')].find(d =>
                d.textContent.startsWith('C:')), NodeFilter.SHOW_TEXT), out = [];
                while (walk.nextNode()) { const r = document.createRange(); r.selectNodeContents(walk.currentNode);
                    const b = r.getClientRects()[0]; out.push([walk.currentNode.data, Math.round(b.top), b.left]); }
                return out; })()""" % folder)
            self.assertEqual("".join(d[0] for d in drawn), f"C:\\{folder}\\{report}[U+202E]fdp.exe")
            self.assertEqual([d[0] for d in drawn], ["C:\\", folder, "\\", report, "[U+202E]fdp.exe"])
            for a, b in zip(drawn, drawn[1:], strict=False):
                self.assertTrue(b[1] > a[1] + 5 or b[2] > a[2], (language, a, b))       # to the right, or on the next line

    def test_arabic_keeps_names_and_codes_left_to_right(self):
        self.scan()
        self.b.run("document.querySelector('#lang').click()")
        self.assertEqual(self.b.run("[...new Set([...document.querySelectorAll('#list code, .cells, .score strong')]"
                                    ".map(e => getComputedStyle(e).direction))]"), ["ltr"])
        self.assertNotIn("undefined", self.b.run("document.body.innerText"))

    def test_colours_can_be_read(self):
        """WCAG 2 asks for a contrast of 4.5 for normal text."""
        for dark in (False, True):
            self.b.open(self.home, dark=dark)
            weak = {k: round(v, 2) for k, v in self.b.run(CONTRAST).items() if v < 4.5}
            self.assertEqual(weak, {}, "dark" if dark else "light")

    def test_report_on_paper(self):
        for language in ("en", "ar"):
            with self.subTest(language):
                self.scan()
                if language == "ar":
                    self.b.run("document.querySelector('#lang').click()")
                self.b.run("document.querySelector('#print').click(); document.querySelector('#rtitle').value = "
                           "'<b>Case</b> 12'; document.querySelector('#export').close()")
                pdf = self.b.pdf()
                self.assertTrue(pdf.startswith(b"%PDF-"))
                sizes = set(re.findall(rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]", pdf))
                self.assertEqual({(round(float(w)), round(float(h))) for w, h in sizes}, {(595, 842)})      # A4
                self.assertIn(len(re.findall(rb"/Type /Page\b", pdf)), range(2, 6))
                # beforeprint made the report and afterprint took it away again
                self.assertEqual(self.b.run("[document.querySelector('#report').children.length, document.title, "
                                            "document.body.className]"), [0, "Sarab", "has"])
                self.quiet()

    def test_report_layout(self):
        """The same report, looked at with the width of the paper inside its margins."""
        self.scan(width=695)
        self.b.run("document.querySelector('#print').click(); document.querySelector('#rtitle').value = '<b>Case</b>'; "
                   "document.querySelector('#export').close()")
        self.b.ask("Emulation.setEmulatedMedia", media="print")
        for _ in ("en", "ar"):
            self.b.run("dispatchEvent(new Event('beforeprint'))")
            state = self.b.run("""(() => { const r = document.querySelector('#report'), vis = e => e.checkVisibility();
                return {main: vis(document.querySelector('main')), report: vis(r), wide: document.documentElement.scrollWidth,
                        buttons: [...r.querySelectorAll('button')].filter(vis).length, title: r.querySelector('h1').textContent,
                        articles: r.querySelectorAll('article').length, rows: r.querySelectorAll('tbody tr').length,
                        cards: document.querySelectorAll('#list article').length,
                        out: [...r.querySelectorAll('*')].filter(e => { const b = e.getBoundingClientRect();
                              return b.width && (b.left < -1 || b.right > 696) }).map(e => e.outerHTML.slice(0, 150))} })()""")
            self.assertEqual((state["main"], state["report"], state["buttons"], state["title"], state["out"]),
                             (False, True, 0, "<b>Case</b>", []))
            self.assertLessEqual(state["wide"], 695)
            self.assertEqual(state["articles"], state["cards"])
            self.assertEqual(state["rows"], state["cards"])
            self.b.run("dispatchEvent(new Event('afterprint')); document.querySelector('#lang').click()")

    def test_html_report_file(self):
        with open(self.log, "rb") as f:
            report = scan(read(f, "hostile.jsonl"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "report.html")
            path.write_text(output.html_report([("hostile.jsonl", report)]), encoding="utf-8")
            for width in (1280, 360):
                self.b.open(path.as_uri(), width=width)
                self.assertEqual(self.b.run("[typeof bad, document.scripts.length, "
                                            "document.querySelectorAll('img,#fromlog').length]"), ["undefined", 0, 0])
                self.assertLessEqual(self.b.run("document.documentElement.scrollWidth"), width)
                self.assertGreater(self.b.run("Math.min(...[...document.querySelectorAll('.row code')].map(e => "
                                              "e.parentElement.getBoundingClientRect().width))"), 200)
                self.assertEqual(self.b.problems()[0], [])


if __name__ == "__main__":
    unittest.main()
