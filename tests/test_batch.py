"""Many files: folders, wildcards, gzip-compressed and rotated logs, and parallel scanning."""
import gzip
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sarab import batch
from sarab.__main__ import main

TRICK = '{"Image": "C:\\\\invoice\\u202efdp.exe"}\n'


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        (self.root / "old").mkdir()
        (self.root / ".git").mkdir()
        (self.root / "a.jsonl").write_text(TRICK, encoding="utf-8")
        (self.root / "app.log.1").write_text(TRICK, encoding="utf-8")
        with gzip.open(self.root / "old" / "b.jsonl.2.gz", "wt", encoding="utf-8") as f:
            f.write(TRICK * 3)
        (self.root / ".git" / "c.log").write_text(TRICK, encoding="utf-8")
        (self.root / "notes.md").write_text(TRICK, encoding="utf-8")
        (self.root / "broken.log.gz").write_bytes(b"not gzip")

    def tearDown(self):
        self.folder.cleanup()

    def names(self, *args):
        return [Path(n).relative_to(self.root).as_posix() for n in batch.expand([str(a) for a in args])]

    def test_log_names(self):
        for name in ("a.log", "a.LOG", "a.jsonl.gz", "app.log.1", "app.log.12.gz", "x.evtx", "y.csv"):
            self.assertTrue(batch.is_log(Path(name)), name)
        for name in ("a.md", "a.py", "a.gz", "image.png", "log"):
            self.assertFalse(batch.is_log(Path(name)), name)

    def test_folder(self):
        self.assertEqual(self.names(self.root), ["a.jsonl", "app.log.1", "broken.log.gz", "old/b.jsonl.2.gz"])

    def test_wildcard(self):
        self.assertEqual(self.names(self.root / "**" / "*.gz"), ["broken.log.gz", "old/b.jsonl.2.gz"])

    def test_gzip_and_errors(self):
        results = {Path(n).name: (r, e) for n, r, e in batch.scan_files(batch.expand([str(self.root)]))}
        self.assertEqual(results["b.jsonl.2.gz"][0].records, 3)
        self.assertEqual(results["b.jsonl.2.gz"][0].counts["high"], 3)
        self.assertIsNone(results["broken.log.gz"][0])
        self.assertTrue(results["broken.log.gz"][1])

    def test_parallel_gives_the_same_results_in_the_same_order(self):
        names = batch.expand([str(self.root)])
        one = [(n, r.counts if r else e) for n, r, e in batch.scan_files(names, jobs=1)]
        many = [(n, r.counts if r else e) for n, r, e in batch.scan_files(names, jobs=3)]
        self.assertEqual(one, many)

    def test_command(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(["scan", str(self.root), "--jobs", "2"])
        self.assertEqual(status, 2)                     # the broken file is an error
        self.assertIn("broken.log.gz", err.getvalue())
        self.assertIn("In all: 3 files, 5 records, 5 high", out.getvalue())

    def test_empty_folder(self):
        empty = self.root / "empty"
        empty.mkdir()
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(empty)]), 2)


if __name__ == "__main__":
    unittest.main()
