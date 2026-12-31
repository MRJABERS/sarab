"""The scanner, the file readers and the web page."""
import contextlib
import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from sarab import web
from sarab.__main__ import main
from sarab.checks import CHECKS
from sarab.display import on_screen, pieces, reveal
from sarab.measure import noticed, scanner_alarms
from sarab.readers import ReadError, read
from sarab.scan import check_text, describe, scan
from sarab.tricks import TRICKS
from sarab.web import make_server


def ids(text):
    return [c.id for c, _, _ in check_text(text)]


def records(data, name, encoding=None):
    return list(read(io.BytesIO(data if isinstance(data, bytes) else data.encode()), name, encoding))


class CheckTests(unittest.TestCase):
    def test_every_trick_is_noticed_and_plain_versions_are_quiet(self):
        for t in TRICKS:
            with self.subTest(t.id):
                self.assertTrue(noticed(t.tricked))
                # the plain version of the padding trick uses 24 real spaces, which is suspicious too
                self.assertEqual(noticed(t.plain), ["padded-extension"] if t.id == "blank-padding" else [])

    def test_normal_text_is_quiet(self):
        self.assertEqual(list(scanner_alarms()), [])

    def test_checks_the_tricks_do_not_cover(self):
        self.assertEqual(ids("hello" + "".join(chr(0xE0000 + ord(c)) for c in "ignore")), ["invisible-tags"])
        self.assertEqual(ids("report\u200f 12"), ["direction-without-arabic"])
        self.assertEqual(ids("http://\u0661\u0669\u0662.\u0661\u0666\u0668.\u0661.\u0661/"), ["arabic-port"])
        self.assertEqual(ids("login ok\radmin"), ["overwritten-line"])

    def test_normal_things_that_look_close(self):
        for text in ("\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",      # flag of England
                     "\x1b[31mred\x1b[0m", "\u0661\u0662/\u0661\u0662/\u0662\u0660\u0662\u0666", "می\u200cخواهم", "100% نعم"):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])

    def test_coded_text_is_decoded(self):
        for text in ("GET /invoice%E2%80%AEfdp.exe", "file invoice\\u202efdp.exe",
                     "type=PATH name=" + "a\u202efdp.exe".encode().hex().upper()):
            with self.subTest(text):
                (check, _, layers), = check_text(text)
                self.assertEqual((check.id, bool(layers)), ("direction-in-program", True))

    def test_arabic_text_is_complete(self):
        for c in CHECKS:
            self.assertRegex(c.title_ar, "[\u0600-\u06ff]")
            self.assertRegex(c.why_ar, "[\u0600-\u06ff]")

    def test_hostile_text_does_not_hang(self):
        n = 200_000
        for text in ("powershell " * (n // 11) + "\u200f", "copy " * (n // 5) + "ا", "copy ا" * (n // 6),
                     "\x1b[" + "8;" * n, "\u202e" * n, "\u3164" * n, "\u0661." * n, "%E2%80%AE" * (n // 9),
                     "a\u200c" * n, "\\u202e" * (n // 6), "name=" + "E2" * n + "\u200f"):
            with self.subTest(ascii(text[:12])):
                t0 = time.process_time()
                check_text(text)
                self.assertLess(time.process_time() - t0, 3)


class DisplayTests(unittest.TestCase):
    def test_terminal_codes_never_reach_the_terminal(self):
        text = "a\x1b[2K\rb\x9b1m\x07\u202e"
        self.assertTrue(reveal(text).isprintable())
        report = scan([("line\x1b[1m", {"na\x1bme": text})])
        self.assertNotIn("\x1b", "".join(describe(f) for f in report.findings))

    def test_erased_line_shows_only_the_end(self):
        self.assertEqual(on_screen("secret #\x1b[2K\rls"), "ls")

    def test_pieces_keep_the_ending_after_an_arabic_name(self):
        name = "\u062a\u0642\u0631\u064a\u0631"
        self.assertEqual(pieces(f"D:\\{name}.exe {name}-2026(1).pdf"),
                         [["D:", False], ["\\", False], [name, False], [".exe", False], [" ", False],
                          [name, False], ["-2026(1).pdf", False]])

    def test_pieces_keep_everything_in_order(self):
        text = "copy الفارغ الرواتب \u202ex"
        self.assertEqual("".join("\u202e" if special else t for t, special in pieces(text)), text)


class ReaderTests(unittest.TestCase):
    def test_formats(self):
        nested = {"Event": {"Data": {"Image": "a.exe", "Id": 4, "Tags": ["x", "y"]}}}
        want = {"Event.Data.Image": "a.exe", "Event.Data.Tags[0]": "x", "Event.Data.Tags[1]": "y"}
        self.assertEqual(records(json.dumps(nested) + "\n" + json.dumps(nested), "a.jsonl"),
                         [("line 1", want), ("line 2", want)])
        self.assertEqual(records(json.dumps([nested, nested], indent=2), "a.json"),
                         [("event 1", want), ("event 2", want)])
        self.assertEqual(records(json.dumps([nested, nested]), "a.json"), [("line 1", want), ("line 1", want)])
        self.assertEqual(records("user,cmd\r\nhuda,ls\r\n", "a.csv"), [("row 2", {"user": "huda", "cmd": "ls"})])
        self.assertEqual(records("one\r\n\r\n{not json\n", "a.log"),
                         [("line 1", {"line": "one"}), ("line 3", {"line": "{not json"})])

    def test_encodings(self):
        self.assertEqual(records("سجل".encode("utf-16"), "a.txt"), [("line 1", {"line": "سجل"})])
        self.assertEqual(records("سجل".encode("cp1256"), "a.txt", "cp1256"), [("line 1", {"line": "سجل"})])

    def test_bad_files_give_a_clear_error(self):
        for data, name in ((b"\x00\x01\x02", "a.bin"), (b"not a log", "a.evtx"), (b"{\n broken", "a.json"),
                           (b'{"a":' * 5000, "a.json"), (b"[\n" * 5000, "a.json")):
            with self.subTest(name=name, start=data[:6]):
                try:
                    records(data, name)
                except ReadError as e:
                    self.assertTrue(str(e))

    def test_empty_file(self):
        self.assertEqual(records(b"", "a.log"), [])


class CommandTests(unittest.TestCase):
    def test_scan_and_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp, "events.jsonl"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["export", path]), 0)
                self.assertEqual(main(["scan", path, "--json"]), 0)
            found = {json.loads(line)["check"] for line in out.getvalue().splitlines()[1:]}
            self.assertGreaterEqual(len(found), 12)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", str(Path(tmp, "missing.log"))]), 2)

    def test_limit_still_counts_everything(self):
        report = scan([(str(i), {"x": "a\u200cb"}) for i in range(10)], limit=3)
        self.assertEqual((len(report.findings), report.total), (3, 10))


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server()
        cls.port = cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def ask(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def test_only_listens_on_this_computer(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_page_and_example(self):
        r, body = self.ask("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        r, body = self.ask("GET", "/api/example")
        self.assertGreaterEqual(json.loads(body)["total"], len(TRICKS))

    def test_scan(self):
        r, body = self.ask("POST", "/api/scan", "mimi\u200ckatz.exe".encode(), X_Sarab="1", X_File_Name="a.log")
        found, = json.loads(body)["findings"]
        self.assertEqual((r.status, found["check"], found["screen"]), (200, "hidden-in-word", "mimikatz.exe"))

    def test_other_websites_are_refused(self):
        self.assertEqual(self.ask("POST", "/api/scan", b"x")[0].status, 403)                # no special header
        self.assertEqual(self.ask("GET", "/", Host="evil.test")[0].status, 403)             # wrong address

    def test_bad_uploads(self):
        r, body = self.ask("POST", "/api/scan", b"\x00\x01", X_Sarab="1", X_File_Name="a.bin")
        self.assertEqual(r.status, 400)
        self.assertIn("binary", json.loads(body)["error"])
        self.assertEqual(self.ask("POST", "/api/scan", b"", X_Sarab="1", Content_Length=str(10**12))[0].status, 413)
        self.assertEqual(self.ask("POST", "/api/scan", b"", X_Sarab="1", X_File_Name="a.EVTX",
                                  Content_Length=str(web.MAX_EVTX + 1))[0].status, 413)
        self.assertEqual(self.ask("GET", "/../sarab/web.py")[0].status, 404)

    def test_big_upload_is_read_piece_by_piece(self):
        """Not kept in memory, and what is far past the first piece is still checked."""
        line, count, biggest = b"GET /index.html 200\n", 200_000, []
        take = web.Upload._take
        body = line * count + "mimi\u200ckatz.exe\n".encode()
        with mock.patch.object(web.Upload, "_take", lambda u, n: biggest.append(len(d := take(u, n))) or d):
            r, answer = self.ask("POST", "/api/scan", body, X_Sarab="1", X_File_Name="big.log")
        self.assertEqual((r.status, json.loads(answer)["records"], json.loads(answer)["total"]), (200, count + 1, 1))
        self.assertLessEqual(max(biggest), 65536)

    def test_refused_file_still_gets_an_answer(self):
        """The rest of the file must be taken in first, or the browser shows a broken connection instead."""
        r, body = self.ask("POST", "/api/scan", b"MZ\x90" + bytes(20_000_000), X_Sarab="1", X_File_Name="a.log")
        self.assertEqual(r.status, 400)
        self.assertIn("binary", json.loads(body)["error"])

    def test_upload_gives_the_same_bytes_as_a_file(self):
        data = bytes(range(256)) * 600
        for steps in ((-1,), (10, 65536, 70000, -1), (65536, 0, -1)):
            up = web.Upload(io.BytesIO(data), len(data))
            self.assertEqual(up.read(100), data[:100])
            up.seek(0)
            self.assertEqual(b"".join(up.read(n) for n in steps) + b"".join(iter(lambda u=up: u.read(9999), b"")), data)
            self.assertRaises(io.UnsupportedOperation, up.seek, 0)
        with self.assertRaises(ConnectionError):                    # cut off: never reported as a finished scan
            web.Upload(io.BytesIO(data), len(data) + 1).read()


if __name__ == "__main__":
    unittest.main()
