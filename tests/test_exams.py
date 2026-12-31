"""The two exams of tools/: tricks and harmless events that were written before looking at the result.
See docs/benchmarks.md for the first results."""
import base64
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

    def test_every_check_stays_quiet(self):
        alarms, examples = tool("corpus").measure(5000)
        self.assertEqual(alarms.total(), 0, examples)

    def test_names_after_the_command_are_not_part_of_it(self):
        copy = 'robocopy "تقرير" "D:\\Archive" /MIR'
        quoted = copy.replace("\\", "\\\\").replace('"', '\\"')
        for text in (f'CommandLine="{copy}" User="سلمى رضا"', f'{{"CommandLine": "{quoted}", "User": "سلمى رضا"}}',
                     'TargetFilename="فاتورة - Copy & كشف.pdf"'):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])
        for text in ('robocopy "تقرير" "فاتورة" /MIR', 'CommandLine="robocopy "تقرير" "فاتورة" /mir" User="x"',
                     '{"CommandLine": "robocopy \\"تقرير\\" \\"فاتورة\\" /PURGE", "User": "x"}'):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), ["swapped-names"])

    def test_only_a_copy_that_deletes_counts(self):
        long = "أرشيف " * 60
        for text in ("robocopy الفارغ الرواتب /MIR", "robocopy.exe الفارغ الرواتب /E /R:1 /purge", "robocopy הריק השכר -mir",
                     'C:\\Windows\\System32\\Robocopy.exe" "الفارغ" "الرواتب" *.* /MOVE', "robocopy الفارغ الرواتب /mov",
                     "rsync -a --delete الفارغ/ الرواتب/", "rsync -a الفارغ/ الرواتب/ --delete-after",
                     "rsync --remove-source-files -a خالی حقوق", "rsync -a --del الفارغ الرواتب",
                     "rclone sync الفارغ الرواتب", "rclone move الفارغ الرواتب -v",
                     f'robocopy "{long}" "{long}" /MIR'):                       # the option stands far behind
            with self.subTest(ascii(text[:80])):
                self.assertEqual(ids(text), ["swapped-names"])
        for text in ("copy تقرير فاتورة", "move تقرير فاتورة", "mv تقرير فاتورة", "cp -a تقرير فاتورة", "ren تقرير فاتورة",
                     "xcopy تقرير فاتورة /s", "robocopy الصور الأرشيف /E", "rsync -a الصور الأرشيف", "scp تقرير فاتورة",
                     "rclone copy الصور الأرشيف", "robocopy الصور الأرشيف /E /log:mir", "robocopy الصور الأرشيف /MIRROR"):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])


class SecondExamTests(unittest.TestCase):
    """tools/holdout2.py. Its first score, before any fix, was 304 of 480."""

    def test_the_score_does_not_fall(self):
        caught, _ = tool("holdout2").measure()
        self.assertGreaterEqual(caught.total(), 449)

    def test_each_new_kind(self):
        wide = base64.b64encode("Start-Process C:\\x\\mimi\u200bkatz.exe".encode("utf-16-le")).decode()
        narrow = base64.b64encode("run mimi\u200bkatz.exe".encode()).decode()
        for text, check in (
                (f"powershell -NoP -enc {wide}", "hidden-in-word"), (f'powershell /EncodedCommand "{wide}"', "hidden-in-word"),
                (f"echo {narrow} | base64 -d | sh", "hidden-in-word"), (f"FromBase64String('{narrow}')", "hidden-in-word"),
                ("mimi%%e2%%80%%8bkatz", "hidden-in-word"), ("mimi%E2%80\\x8bkatz", "hidden-in-word"),
                ("mimi&#x0000200b;katz", "hidden-in-word"), ("mimi&#226;&#128;&#139;katz", "hidden-in-word"),
                ("mimi\u00e2\u20ac\u2039katz", "hidden-in-word"), ("mimi\\uu200bkatz", "hidden-in-word"),
                ("mimi\\x200bkatz", "hidden-in-word"), ("a\\202e b", "override"),
                ("admin\u2063", "hidden-in-word"), ("\u200cadmin", "hidden-in-word"), ("run \U000e0061 now", "hidden-in-word"),
                ("chrome\U000e0130 -a", "hidden-in-word"), ("invoice.txt\0.exe", "padded-extension"),
                ("فاتورة.pdf\u2028.exe", "padded-extension"), ("C:\\Windows \\System32\\cmd.exe", "imitates-program"),
                ("C:\\ProgramData\u3164\\a.exe", "imitates-program"), ('{"a": "C:\\\\Windows \\\\System32\\\\x.exe"}', "imitates-program"),
                ("dir \u00e2\u20ac\u00aecod.3aka3.scr", "direction-in-program"), ("cmd /c \u0299\u1d07\u1d00\u1d04\u1d0f\u0274", "lookalike-letters"),
                ("ping 8\uff618\uff618\uff618", "disguised-sign"), ("curl http://192.168.1.\u00b2/x", "disguised-sign"),
                ("https://m\u1ecbcrosoft.com/", "fake-domain")):
            with self.subTest(ascii(text)):
                self.assertIn(check, ids(text))

    def test_ordinary_text_that_looks_close(self):
        arabic = base64.b64encode("Write-Host 'تقرير المبيعات'".encode("utf-16-le")).decode()
        for text in ("forfiles /p c:\\windows\\system32 /m notepad.exe", "wusa.exe a.cab /extract:C:\\Windows /quiet",
                     "copy C:\\Windows \\\\server\\share", "dir C:\\Windows \\", f"powershell -enc {arabic}", "grep -e ABCDEFGHIJKLMNOPQRSTUVWXYZABCD file", "C:\\data\\2026 report\\a.txt",
                     "C:\\data\\2060 report", "size\\x2060", "a.txt b.exe", "*.txt\0*.exe", "C:\\Program Files \\App\\a.exe",
                     "D:\\My Windows \\a.txt", "https://café.com/", "\ufeffTimeCreated", "\ufeff", "10.0.0.1 \u00b2", "x\u00b2 + 1.5",
                     "flags \U0001f1f6\U0001f1e6\U0001f1f8\U0001f1e6", "note\u00b9 1.2.3.4", "50%% off", "Caf\u00c3\u00a9", "ok \u2764\ufe0f",
                     "nice \u029f\u026a", "東京\U000e0100"):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])

    def test_the_way_back_to_a_base64_command(self):
        data = base64.b64encode("run mimi\u200bkatz.exe".encode()).decode()
        (_, _, layers), = check_text(f"echo {data} | base64 -d")
        self.assertEqual([name for name, _ in layers], ["stored", "base64 command"])
        self.assertIn(data, layers[0][1])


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
