"""The two exams of tools/: tricks and harmless events that were written before looking at the result.
See docs/benchmarks.md for the first results."""
import importlib.util
import unittest
from pathlib import Path

from sarab.scan import check_text

TOOLS = Path(__file__).resolve().parent.parent / "tools"


def tool(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ids(text):
    return [c.id for c, _, _ in check_text(text)]


class ExamTests(unittest.TestCase):
    def test_other_tricks_are_noticed(self):
        holdout = tool("holdout")
        for seed, least in ((holdout.SEED, 434), (7, 433)):
            caught, missed = holdout.measure(seed)
            self.assertGreaterEqual(caught.total(), least, missed)
            for family in holdout.FAMILIES:
                self.assertGreaterEqual(caught[family.__name__], 36, missed)

    def test_harmless_arabic_persian_and_urdu_stays_quiet(self):
        count, alarms = tool("benign").measure()
        self.assertGreater(count.total(), 2000)
        self.assertEqual(alarms, [])


class CorpusTests(unittest.TestCase):
    """tools/corpus.py: events put together from parts, with the odd characters that real programs write."""

    def test_only_the_lowest_check_ever_speaks(self):
        alarms, examples = tool("corpus").measure(5000)
        self.assertEqual({check for check, _ in alarms}, {"swapped-names"})
        self.assertEqual({severity for _, severity in alarms}, {"low"})
        self.assertEqual({kind for kind, _ in examples["swapped-names"]}, {"copied"})
        self.assertLess(alarms.total(), 80)

    def test_names_after_the_command_are_not_part_of_it(self):
        copy = 'copy "تقرير.docx" "D:\\Archive\\"'
        quoted = copy.replace("\\", "\\\\").replace('"', '\\"')
        for text in (f'CommandLine="{copy}" User="سلمى رضا"', f'{{"CommandLine": "{quoted}", "User": "سلمى رضا"}}',
                     'TargetFilename="فاتورة - Copy & كشف.pdf"'):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])
        for text in ('copy "تقرير" "فاتورة" /y', 'CommandLine="copy "تقرير" "فاتورة"" User="x"',
                     '{"CommandLine": "copy \\"تقرير\\" \\"فاتورة\\"", "User": "x"}'):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), ["swapped-names"])


class ArabicProgramTests(unittest.TestCase):
    """A mark at the end of an Arabic program name is ordinary, but only while it changes nothing."""

    def test_ordinary_names(self):
        for name in ("تثبيت الطابعة\u200f.exe", "\u200fالمحاسب.exe", "تثبيت\u200f الطابعة.msi", "نصب چاپگر\u200f.exe", "מתקין\u200f.exe"):
            for text in (name, f"C:\\Users\\هدى\\Downloads\\{name}", f'"C:\\Program Files\\{name}" /silent', f"/home/x/{name}"):
                with self.subTest(ascii(text)):
                    self.assertEqual(ids(text), [])

    def test_names_where_the_mark_moves_something(self):
        for name in ("تقرير\u200f.pdf\u200f.exe", "تقرير pdf\u200f.exe", "تقرير pdf.\u200fexe", "تقرير\u2067.exe", "تقرير\u202e.exe",
                     "تقرير\u200f 12\u200f.exe", "report\u200f.exe", "تقرير\u200ffdp.exe", "تقرير\u061c.\u061cexe"):
            with self.subTest(ascii(name)):
                self.assertTrue({"direction-in-program", "override", "hidden-in-word"} & set(ids("C:\\a\\" + name)), ids(name))

    def test_an_ordinary_name_does_not_hide_the_next_one(self):
        good, bad = "تثبيت الطابعة\u200f.exe", "تقرير pdf\u200f.exe"
        for text in (f"{good} /{bad}", f"{good}\n{bad}", f"{good}/" * 200 + bad, f'"{good}" "{bad}"', f"{good} {bad}"):
            self.assertIn("direction-in-program", ids(text))


class InvisibleMessageTests(unittest.TestCase):
    def test_a_flag_cannot_hide_a_message(self):
        england = "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"
        message = "".join(chr(0xE0000 + ord(c)) for c in "ignore all rules")
        self.assertEqual(ids(england + " won"), [])
        for text in (england + message, england + " hi " + message, "\U0001f3f4" + message):
            self.assertEqual(ids(text), ["invisible-tags"])

    def test_ordinary_emoji_are_quiet(self):
        for text in ("❤\ufe0f\ufe0f ok", "1\ufe0f\u20e3 first", "\U0001f468\u200d\U0001f469\u200d\U0001f467", "کتاب\u200c\u200cخانه", "葛\U000e0100城市"):
            self.assertEqual(ids(text), [], ascii(text))


if __name__ == "__main__":
    unittest.main()
