"""Things that made Sarab slow once. The full comparison with the last release is in tools/benchmark.py."""
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path

from sarab import checks
from sarab.watch import check_line
from tests.test_exams import tool


FILLERS = ("%%41", "&#0", "&#000000", "\u00e2\u20ac", " -e A", "base64 ", "FromBase64String('", "1\uff61", "://a\uff61", "\\Windows  ", "\\\\Windows \\\\",
           "a.txt\0", "\\200b", "\\x2066", "%41\\x41", "\u00b2.", "\U000e0100", "\u1d00",
           " ", "a", "\u00e9", "\u200f", "%41", "\\u0061", ".", "a.", "xn--", "\x1b[", "\"", "cp ", "\u0627", "/", "&#65;", "-p ",
           "https://", "\u00e9.", "=?utf-8?q?", "a\u200b", "0\u0660", "1.", "\\", "[char]65+", "powershell ", "net\u00a0",
           "<!--", ".exe", "\u00e9/", '{"a":', "\u0627 cp ", "\u0435", "=E2=80", "<U+0041>", "`", "^a", "\r",
           "type=EXECVE a0=", "SHA256=", "Image: \n", "\u202a+", "\u200e1")


class SpeedTests(unittest.TestCase):
    def test_no_digit_is_forgotten(self):
        """checks.py looks for digits up to U+1FFFF only, because looking further slows every start."""
        late = [n for n in range(0x20000, 0x110000) if unicodedata.category(chr(n)) == "Nd"]
        self.assertEqual(late, [])
        for ch in "\u0660\u06f5\u0967\U0001e955\U0001fbf0":
            self.assertIn(ch, checks._NUMBERS)

    def test_a_scan_starts_without_network_code(self):
        code = "import sys, sarab.scan; print(sorted({'ssl', 'http.client', 'urllib.request'} & set(sys.modules)))"
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
        self.assertEqual(done.stdout.strip(), "[]")

    def test_watch_remembers_what_it_checked(self):
        known = {}
        line = '{"Image": "C:\\\\تقرير\u202efdp.exe"}'.encode()
        first = check_line("a.log", 1, line, known=known)
        self.assertEqual(len(known), 2)                 # the name and the value
        known.update(dict.fromkeys(known, []))
        self.assertEqual(check_line("a.log", 2, line, known=known), [])
        self.assertTrue(first)

    def test_time_grows_with_the_length_not_faster(self):
        """Twice the text may take twice the time. A pattern that restarts at every place takes 4 times as long."""
        name = "C:\\a\\invoice\u202efdp.exe"
        for filler in FILLERS:
            times = []
            for size in (10_000, 40_000):
                text = name + (filler * size)[:size] + name
                runs = []
                for _ in range(2):
                    start = time.process_time()
                    check_line("a.log", 1, text.encode())
                    runs.append(time.process_time() - start)
                times.append(min(runs))
            with self.subTest(ascii(filler)):
                self.assertLess(times[1], times[0] * 9 + 0.1)       # 4 times the text; 16 times would be a bad pattern


class BudgetTests(unittest.TestCase):
    def test_over_budget(self):
        over = tool("benchmark").over
        self.assertEqual(over([1.2, 50, 1, 0, None], [1.0, 50, 1, 0, None], 1.3), [])
        self.assertEqual(over([1.5, 50, 1, 0, None], [1.0, 50, 1, 0, None], 1.3), ["1.50 times the time"])
        self.assertEqual(over([1.0, 150, 1, 0, None], [1.0, 50, 1, 0, None], 1.3), ["3.00 times the memory"])
        self.assertEqual(over([0.04, 50, 1, 0, None], [0.01, 50, 1, 0, None], 1.3), [])      # too short to say

    def test_every_kind_is_measured(self):
        benchmark = tool("benchmark")
        with tempfile.TemporaryDirectory() as folder:
            kinds = {kind: path for kind, path, _ in benchmark.samples(folder, 3000)}
            self.assertEqual(set(kinds), {"start", *benchmark.KINDS, "watch", "delay", "characters", "spaces"})
            for kind in ("start", "jsonl", "watch", "delay", "spaces"):
                seconds, memory, records, found, error = benchmark.measure(benchmark.ROOT, kind, kinds[kind])
                with self.subTest(kind):
                    self.assertIsNone(error)
                    self.assertGreater(min(memory, records), 0)
                    self.assertGreaterEqual(seconds, 0)             # the clock of Windows moves in steps of 16 ms
                    self.assertEqual(found > 0, kind in ("delay", "spaces"))
        self.assertTrue(Path(benchmark.ROOT, "sarab").is_dir())
