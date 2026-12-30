"""Coded text: every kind of code is undone, the way back is right, and the work has a limit."""
import base64
import random
import time
import unittest

from sarab.decode import JOINED, LAYERS, NAMES_AR, STEPS, _once, _redo, coded, decodings, history
from sarab.output import json_lines
from sarab.scan import check_text, describe, scan

HIDDEN = "\u200b"
FORMS = ("mimi%E2%80%8Bkatz", "mimi%25E2%2580%258Bkatz", "mimi%u200Bkatz", "mimi\\xe2\\x80\\x8bkatz", "mimi\\u200bkatz",
         "mimi\\U0000200bkatz", "mimi\\u{200b}katz", "mimi&#8203;katz", "mimi&#x200B;katz", "mimi&#8203katz",
         "mimi&ZeroWidthSpace;katz", "mimi&amp;#8203;katz", "mimi`u{200b}katz", '"mimi$([char]0x200b)katz"',
         "'mimi'+[char]8203+'katz'", "'mimi' + ([char]0x200B) + 'katz'", "=?utf-8?Q?mimi=E2=80=8Bkatz?=",
         "=?utf-8?B?" + base64.b64encode("mimi\u200bkatz".encode()).decode() + "?=")


def ids(text):
    return [c.id for c, _, _ in check_text(text)]


class CodeTests(unittest.TestCase):
    def test_every_code_is_undone(self):
        for text in FORMS:
            with self.subTest(text):
                self.assertTrue(text.isascii())
                (check, around, layers), = check_text(text)
                self.assertEqual(check.id, "hidden-in-word")
                self.assertIn("mimi\u200bkatz", around)
                self.assertEqual(layers[0], ("stored", text))
                self.assertEqual(layers[-1][1], around)

    def test_two_units_make_one_character(self):
        self.assertIn("imitates-program", ids("\\ud835\\udda6imikatz"))
        self.assertIn("\\ud835 half", dict((w, p) for p, w in decodings("\\ud835 half \\u0041")).popitem()[1])

    def test_escape_signs_between_letters(self):
        self.assertIn("imitates-program", ids("p^\u043e^wershell"))
        self.assertIn("imitates-program", ids("p`\u043ewershell"))

    def test_ordinary_coded_text_is_quiet(self):
        for text in ("a&b=c&d=1", "R&D budget 100%", "x^2 + y^2", "https://a.example/?q=%D9%85%D9%84%D9%81&lang=ar",
                     "$([char]27)[31mred$([char]27)[0m", "'a'+[char]13+[char]10+'b'", "&lt;b&gt;text&lt;/b&gt;",
                     "=?utf-8?B?2KrZgtix2YrYsQ==?=", "=?utf-8?B?broken?=", "=?no-such-charset?Q?abc?=", "C:\\Users\\u1234"):
            with self.subTest(text):
                self.assertEqual(ids(text), [])

    def test_arabic_and_english_names(self):
        for name in [s.name for s in STEPS] + [JOINED, "stored"]:
            self.assertRegex(NAMES_AR[name], "[\u0600-\u06ff]")


class WayTests(unittest.TestCase):
    def test_the_way_repeats_the_decoding(self):
        """history() decodes again to find the places. It must get the same text."""
        rng = random.Random(8)
        parts = [*FORMS, "%41", "\\x41", "a1=\"b c\" a2=6D69 ", "type=EXECVE ", "name=6D696D69E2808B6B ", "^", "`", " ", "م", "=?="]
        for _ in range(400):
            text = "".join(rng.choices(parts, k=rng.randint(1, 6)))
            for plain, (name, place) in _once(text):
                again, spans = _redo(text, name, place)
                self.assertEqual(again, plain, ascii(text))
                for start, end, before, before_end in spans:
                    self.assertTrue(0 <= start <= end <= len(plain) and 0 <= before <= before_end <= len(text))

    def test_every_step_is_shown_in_order(self):
        text = "x" * 500 + " GET /mimi%25E2%2580%258Bkatz " + "y" * 500
        (_, _, layers), = check_text(text)
        self.assertEqual([name for name, _ in layers], ["stored", "URL code", "URL code"])
        for (_, shown), part in zip(layers, ("%25E2%2580%258B", "%E2%80%8B", HIDDEN), strict=True):
            self.assertIn(part, shown)
            self.assertLess(len(shown), 300)            # only the part around the finding

    def test_audit_values(self):
        name = "mimi\u200bkatz".encode().hex().upper()
        (_, _, layers), = check_text(f"type=PATH item=0 name={name} inode=1")
        self.assertEqual(layers[0][0], "stored")
        self.assertIn(name, layers[0][1])
        self.assertEqual(history("a", (), 0, 1), [("stored", "a")])

    def test_outputs_show_the_way(self):
        report = scan([("line 1", {"url": "/mimi%E2%80%8Bkatz"})])
        self.assertIn("/mimi%E2%80%8Bkatz", describe(report.findings[0]))
        self.assertIn('"step": "URL code", "text": "/mimi[U+200B]katz"', json_lines([("a", report)]))
        self.assertNotIn(HIDDEN, describe(report.findings[0]))


class LimitTests(unittest.TestCase):
    def test_work_has_a_limit(self):
        for part in ("%2525252541", "&amp;amp;amp;#8203;", "a^b`c%41\\x41\\u0041&#65;", "=?a?Q?" + "=41" * 300 + "?=",
                     "name=" + "41" * 200 + " ", "'+[char]8203+'", "[char]", "`u{", "&" * 50, "$([char]("):
            text = part * (200_000 // len(part))
            with self.subTest(part[:20]):
                start = time.perf_counter()
                size = sum(len(plain) for plain, way in decodings(text) if len(way) <= LAYERS)
                self.assertLess(time.perf_counter() - start, 3)
                self.assertLessEqual(size, 8 * len(text))

    def test_quick_look_agrees(self):
        for text in FORMS:
            self.assertTrue(coded(text))
        self.assertFalse(coded("C:\\Windows\\System32\\cmd.exe /c dir"))


if __name__ == "__main__":
    unittest.main()
