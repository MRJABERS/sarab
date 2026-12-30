"""Rules that must hold for any file, checked with random ones. The seed is fixed, so a failure can be repeated;
SARAB_FUZZ=20 runs 20 times more."""
import csv
import gzip
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sarab import allow, output
from sarab.batch import scan_file
from sarab.readers import ReadError, read
from sarab.scan import scan

ROUNDS = int(os.environ.get("SARAB_FUZZ", "1"))
EVIL = "invoice\u202efdp.exe"
LINES = {
    "a.log": f"huda opened {EVIL} today\n".encode(),
    "a.jsonl": (json.dumps({"cmd": EVIL}) + "\n").encode(),
    "a.csv": f'huda,"{EVIL}"\n'.encode(),
}


class Folder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def scan(self, data, name):
        path = self.folder / name
        path.write_bytes(data)
        return scan_file(str(path))[1:]


class NeverHiddenTests(Folder):
    """An attacker who can write into a log must not be able to hide a line that is already in it."""

    def garbage(self, rnd):
        kind = rnd.randrange(8)
        if kind == 0:
            return rnd.randbytes(rnd.randint(1, 60)).replace(b"\n", b"")
        if kind == 1:
            return rnd.choice((b"[", b"{", b'{"a":', b'[{"a":')) * rnd.choice((1, 50, 3000))
        if kind == 2:
            return rnd.choice((b'"', b'""', b'",', b'"\r', b"'")) * rnd.randint(1, 5)
        if kind == 3:
            return b"\x00" * rnd.randint(1, 20)
        if kind == 4:
            return rnd.choice((b"\xed\xa0\x80", b"\xed\xb0\x80", b"\xff\xfe", b"\xc0\x80", b"\xf4\x90\x80\x80", b"\xef\xbb\xbf"))
        if kind == 5:
            return b'{"a": "\\ud800", "\\udfff": 1e9999, "b": ' + b"9" * rnd.choice((5, 5000)) + b"}"
        if kind == 6:
            return rnd.choice((b"%PDF-1.7", b"PK\x03\x04", b"\x1f\x8b\x08", b"MZ\x90\x00", b"SQLite format 3\x00", b"ElfFile"))
        return b"\r" * rnd.randint(1, 3) + b"ok"

    def test_a_line_is_found_whatever_is_around_it(self):
        rnd = random.Random(41)
        for _ in range(900 * ROUNDS):
            name, line = rnd.choice(list(LINES.items()))
            before, after = ([self.garbage(rnd) + b"\n" for _ in range(rnd.randint(0, 3))] for _ in range(2))
            rest = [b"huda signed in from the office\n"] * 5
            data = b"".join([b"user,cmd\n"] * (name == "a.csv") + rest + before + [line] + after + rest)
            with self.subTest(name=name, before=before, after=after):
                report = scan(read(io.BytesIO(data), name))
                self.assertIn("direction-in-program", report.checks)

    def test_what_is_before_a_cut_is_kept(self):
        rnd = random.Random(43)
        for name, line in LINES.items():
            data = b"user,cmd\n" * (name == "a.csv") + line + bytes(rnd.choices(b"abcdef \n", k=4000))
            packed = gzip.compress(data)
            enough = next(n for n in range(len(packed)) if line in self.opened(packed[:n]))
            for cut in {enough, len(packed) - 1, len(packed) - 8, *(rnd.randrange(enough, len(packed)) for _ in range(12 * ROUNDS))}:
                with self.subTest(name=name, cut=cut):
                    report, problem = self.scan(packed[:cut], name + ".gz")
                    self.assertIn("direction-in-program", report.checks)
                    self.assertIn("damaged or cut off", problem)

    @staticmethod
    def opened(packed):
        out = b""
        try:
            with gzip.open(io.BytesIO(packed)) as f:
                while part := f.read1(200):
                    out += part
        except (OSError, EOFError):
            pass
        return out

    def test_a_cut_plain_file_never_fails(self):
        for name, line in LINES.items():
            data = b"user,cmd\n" * (name == "a.csv") + line * 2
            for cut in range(len(data) + 1):
                with self.subTest(name=name, cut=cut):
                    _, problem = self.scan(data[:cut], name)
                    self.assertIsNone(problem)


class DamageTests(Folder):
    def test_random_damage_in_gz_files(self):
        rnd = random.Random(47)
        good = gzip.compress(LINES["a.log"] * 50) + gzip.compress(LINES["a.log"])
        for _ in range(250 * ROUNDS):
            data = bytearray(good)
            for _ in range(rnd.randint(1, 4)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            with self.subTest(bytes(data).hex()):
                _, problem = self.scan(bytes(data), "a.log.gz")
                self.assertNotIn("please report", problem or "")

    def test_files_made_to_fill_the_memory(self):
        """Each in its own process, with a limit in time. The memory is what the process itself says it used."""
        big = 300 * 1024 * 1024
        zeros = gzip.compress(b"\0" * (big // 100), 9) * 100
        cases = {
            "zeros.log.gz": zeros, "twice.log.gz": gzip.compress(zeros),
            "deep.json": b"[\n" + b"[" * 2_000_000, "deep2.json": b"[\n" + b'{"a":' * 500_000 + b"1" + b"}" * 500_000 + b"]",
            "wide.jsonl": b"[" + b"{}," * 1_000_000 + b"{}]\n", "names.jsonl": b"{" + b'"a":1,' * 500_000 + b'"a":1}\n',
            "digits.jsonl": b'{"a":' + b"9" * 3_000_000 + b"}\n", "columns.csv": b"," * 3_000_000 + b"\n" + b"," * 3_000_000,
        }
        running = {}
        for name, data in cases.items():
            (self.folder / name).write_bytes(data)
        tool = Path(__file__).resolve().parent.parent / "tools" / "benchmark.py"
        for name in cases:
            running[name] = subprocess.Popen([sys.executable, "-c", PEAK, str(tool.parent), str(self.folder / name)],
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=tool.parent.parent)
        for name, process in running.items():
            with self.subTest(name):
                try:
                    said = process.communicate(timeout=90)[0]
                finally:
                    process.kill()
                self.assertEqual(process.returncode, 0, said)
                self.assertLess(float(said.split()[-1]), 1000, "MB")


PEAK = ("import sys; sys.path[:0] = [sys.argv[1], '.']\nfrom benchmark import peak\nfrom sarab.batch import scan_file\n"
        "print(scan_file(sys.argv[2])[2]); print(peak())")


class OutputTests(unittest.TestCase):
    def test_half_characters_can_always_be_written(self):
        """JSON can hold half of a character. Every kind of report must still be proper UTF-8."""
        for half in ("\\ud800", "\\udfff", "\\udc00\\ud800"):
            line = f'{{"{half}{EVIL}": "{half}{EVIL}", "path": "C:\\\\{half}"}}'
            results = [("a\udcff.log", scan(read(io.BytesIO(line.encode()), "a.jsonl")))]
            self.assertTrue(results[0][1].total)
            for write in (output.json_lines, output.csv_text, output.sarif, output.cef_lines, output.html_report, allow.baseline):
                with self.subTest(half=half, write=write.__name__):
                    text = write(results).encode("utf-8").decode("utf-8")
                    if write is output.json_lines:
                        [json.loads(one) for one in text.splitlines()]
                    elif write is output.sarif:
                        json.loads(text)
                    elif write is output.csv_text:
                        self.assertEqual(len({len(row) for row in csv.reader(io.StringIO(text))}), 1)


class EvtxTests(Folder):
    def test_a_file_that_is_shorter_than_it_says(self):
        header = bytearray(4096)
        header[:8], header[40:42], header[42:44] = b"ElfFile\x00", (4096).to_bytes(2, "little"), (3).to_bytes(2, "little")
        with self.assertRaises(ReadError):
            list(read(io.BytesIO(bytes(header)), "a.evtx"))

    @unittest.skipUnless(os.name == "nt", "only Windows can make an .evtx file")
    def test_random_damage_in_a_file_from_windows(self):
        path = self.folder / "real.evtx"
        made = subprocess.run(["wevtutil", "epl", "Application", str(path), "/q:*[System[TimeCreated[timediff(@SystemTime) <= 864000000]]]"],
                              capture_output=True)
        if made.returncode or not path.stat().st_size > 4096 + 65536:
            self.skipTest("this computer has no Application log")
        good = path.read_bytes()[:4096 + 65536]
        rnd, start = random.Random(53), time.perf_counter()
        report, problem = self.scan(path.read_bytes()[:4096 + 65536 - 1], "cut.evtx")
        self.assertIn("cut off", problem)
        self.assertGreater(report.records, 0)
        for _ in range(40 * ROUNDS):
            data = bytearray(good)
            for _ in range(rnd.randint(1, 60)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            _, problem = self.scan(bytes(data[:rnd.randrange(4096, len(data))] if rnd.random() < 0.3 else data), "bad.evtx")
            self.assertNotIn("please report", problem or "")
        self.assertLess(time.perf_counter() - start, 60 * ROUNDS)
