"""Files made to use too much memory or time, or to hide a line. Every case here got through version 0.7.0."""
import contextlib
import gzip
import io
import json
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from sarab import batch, readers, watch
from sarab.__main__ import main
from sarab.scan import scan

BAD = "mimi\u200bkatz.exe"


def check(data, name="a.log"):
    return scan(readers.read(io.BytesIO(data if isinstance(data, bytes) else data.encode()), name))


class LongNameTests(unittest.TestCase):
    """The name of a list is repeated for everything in it, and a CSV heading for every row. So one long name in a
    small file could keep Sarab busy for minutes."""

    def seconds(self, data, name):
        start = time.process_time()
        report = scan(readers.read(io.BytesIO(data), name))
        return time.process_time() - start, report

    def test_one_long_name_for_many_values(self):
        long = "é" * 20_000
        line = json.dumps({long: ["x"] * 3000}, ensure_ascii=False).encode()
        table = f"{long},b\n{'x,y' * 1}\n".encode() + b"x,y\n" * 3000
        for data, name in ((line, "a.jsonl"), (table, "a.csv")):
            with self.subTest(name):
                self.assertLess(self.seconds(data, name)[0], 5)     # it was 60 seconds

    def test_a_trick_in_a_long_name_is_still_found(self):
        trick = "a" * 500 + " invoice\u202efdp.exe " + "b" * 500
        nested = {"a" * 200: {"b" * 90: {"mimi\u200bkatz" + "c" * 80: {"d" * 200: "x"}}}}
        for data, name, check in ((json.dumps({trick: ["x", "y"]}).encode(), "a.jsonl", "direction-in-program"),
                                  (json.dumps(nested).encode(), "a.jsonl", "hidden-in-word"),
                                  (f"{trick},b\nx,y\n".encode(), "a.csv", "direction-in-program")):
            with self.subTest(name + check):
                _, report = self.seconds(data, name)
                self.assertIn(check, report.checks)

    def test_every_value_is_kept(self):
        value = {"a" * 400: [{"b": "1"}, {"b": "2"}], "c": {"d": ["3", ["4", {"e" * 301: "5"}]]}, "": "6"}
        self.assertEqual([v for _, v in readers.flatten(value) if len(v) == 1], list("123456"))
        self.assertTrue(all(len(n) <= 300 for n, _ in readers.flatten(value)))

    def test_only_the_numbers_in_list_names_are_left_out(self):
        report = scan([("line 1", {"a\u200bb[0].c": "x", "a\u200bb[1].c": "x", "z\u202e[7]": "x"})])
        self.assertEqual([f.where for f in report.findings], ["line 1"] * 3)


class HiddenLineTests(unittest.TestCase):
    def test_a_line_that_starts_like_another_file_type(self):
        for start in (b"%PDF-1.7 ", b"PK\x03\x04", b"MZ\x90", b"\x1f\x8b", b"\x01" * 40):
            with self.subTest(start):
                self.assertEqual(len(watch.check_line("a.log", 1, start + BAD.encode())), 1)
                rest = b"\nuser signed in from the office" * 40
                self.assertEqual(check(start + b"\n" + BAD.encode() + rest).total, 1)

    def test_real_binary_files_are_still_refused(self):
        for data in (gzip.compress(b"a" * 5000 + bytes(range(256)) * 9), b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + bytes(range(256)) * 20,
                     b"PK\x03\x04" + bytes(200)):
            with self.assertRaises(readers.ReadError):
                check(data)

    def test_an_open_quote_does_not_swallow_a_csv(self):
        with mock.patch.object(readers.csv, "field_size_limit", lambda size, real=readers.csv.field_size_limit: real(5000)):
            report = check('a,b\n1,"\n2,' + BAD + "\n" + ("3," + "x" * 99 + "\n") * 90, "a.csv")
        self.assertEqual(report.total, 1)

    def test_a_trick_on_the_cut_of_a_long_line(self):
        with mock.patch.multiple(readers, MAX_LINE=5000, PIECE=2000, OVERLAP=100):
            for place in (*range(1985, 2003), 4990, 4999, 5005, 9995, 12000):
                report = check("x" * place + " " + BAD + " " + "y" * 9000 + "\nsecond " + BAD + "\n")
                self.assertEqual({f.where for f in report.findings}, {"line 1", "line 2"}, place)
        with mock.patch.multiple(watch, MAX_LINE=2000, OVERLAP=100, CHUNK=700), tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.log")
            for place in (690, 1990, 1999, 3890, 5000):
                log.write_bytes(b"first\n" + b"x" * place + b" " + BAD.encode() + b" " + b"y" * 5000 + b"\nthird " + BAD.encode() + b"\n")
                follower = watch.Follower(log, from_start=True)
                with contextlib.closing(follower.file):
                    found = {n for n, line in follower.lines() if watch.check_line("a", n, line)}
                self.assertEqual(found, {2, 3}, place)


class ResourceTests(unittest.TestCase):
    def memory(self, work):
        tracemalloc.start()
        try:
            work()
            return tracemalloc.get_traced_memory()[1] / 1e6
        finally:
            tracemalloc.stop()

    def test_one_very_long_line_uses_little_memory(self):
        class Endless(io.RawIOBase):
            left = 60_000_000

            def readable(self):
                return True

            def seekable(self):
                return True

            def seek(self, *args):
                return 0

            def readinto(self, buffer):
                size = min(len(buffer), self.left)
                buffer[:size] = b"a" * size
                self.left -= size
                return size
        with mock.patch.multiple(readers, MAX_LINE=1_000_000, PIECE=200_000):
            used = self.memory(lambda: scan(readers.read(io.BufferedReader(Endless()), "a.log")))
        self.assertLess(used, 20)

    def test_watch_reads_a_big_file_in_parts(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(watch, "CHUNK", 100_000):
            log = Path(folder, "a.log")
            log.write_bytes((b"an ordinary line of a log " * 20 + b"\n") * 20_000)
            follower = watch.Follower(log, from_start=True)
            with contextlib.closing(follower.file):
                self.assertLess(self.memory(lambda: [None for _ in follower.lines()] and None), 3)

    def test_repeated_names_are_quick(self):
        start = time.process_time()
        pairs = readers.fields([("a", "b")] * 50_000 + [("a (2)", "c")])
        self.assertLess(time.process_time() - start, 2)             # it took minutes
        self.assertEqual((len(pairs), pairs["a (2)"]), (50_001, "b"))

    def test_too_many_fields_or_columns_are_checked_as_text(self):
        with mock.patch.multiple(readers, MAX_FIELDS=100, MAX_COLUMNS=100):
            many = '{"a":[' + '"x",' * 200 + '"' + BAD + '"]}\n'
            self.assertEqual([f.field for f in check(many).findings], ["line"])
            self.assertEqual([f.field for f in check("a,b\n" + "x," * 200 + BAD + "\n", "a.csv").findings], ["line"])

    def test_a_gzip_bomb_is_stopped_and_reported(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(batch, "GROWN", 1_000_000):
            bomb, normal = Path(folder, "bomb.log.gz"), Path(folder, "app.log.gz")
            bomb.write_bytes(gzip.compress((BAD + "\n").encode() + (b" " * 999 + b"\n") * 12_000))
            normal.write_bytes(gzip.compress("".join(f"{n} user{n * 7919 % 9973} signed in\n" for n in range(60_000)).encode()))
            name, report, error = batch.scan_file(str(bomb))
            self.assertIn("500 times", error)
            self.assertEqual(report.total, 1)                       # what came before it is kept
            self.assertIsNone(batch.scan_file(str(normal))[2])
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", str(bomb)]), 2)

    def test_no_way_of_reading_goes_around_the_limit(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(batch, "GROWN", 1_000_000):
            bomb = Path(folder, "bomb.log.gz")
            bomb.write_bytes(gzip.compress(b" " * 12_000_000))
            ways = {"read": lambda f: f.read(65536), "read1": lambda f: f.read1(65536),
                    "readinto": lambda f: f.readinto(bytearray(65536)), "readinto1": lambda f: f.readinto1(bytearray(65536))}
            for name, way in ways.items():
                self.assertIn(name, vars(batch._Gzip))      # the newest Python has its own version of each of them
                with self.subTest(name), batch._Gzip(str(bomb)) as f:
                    while way(f):
                        pass
                    self.assertIn("500 times", str(f.broken))
                    self.assertLess(f.tell(), bomb.stat().st_size * batch.GROWTH + 2 * 65536)

    def test_standard_input_is_read_as_it_arrives(self):
        source = mock.Mock()
        source.buffer = io.BytesIO(("ok\n" * 100_000 + BAD + "\n").encode())
        with mock.patch.object(batch.sys, "stdin", source):
            stream, _ = batch.open_log("-")
            self.assertLess(source.buffer.tell(), 70_000)
            report = scan(readers.read(stream, "stdin"))
        self.assertEqual((report.records, report.total), (100_001, 1))

    def test_unusual_text_is_read(self):
        for text in (b'{"a":"\\ud800mimi\\u200bkatz"}\n', b"\xef\xbb\xbfa\r\nmimi\xe2\x80\x8bkatz\rb\nc\x00d\n",
                     b"ok \xff\xfe\xfa\nmimi\xe2\x80\x8bkatz", b'{"n":' + b"9" * 5000 + b',"b":"mimi\xe2\x80\x8bkatz"}\n'):
            with self.subTest(text[:20]):
                self.assertIn("hidden-in-word", check(text).checks)


if __name__ == "__main__":
    unittest.main()
