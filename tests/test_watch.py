"""sarab watch: following a growing log, CEF lines, syslog and chat webhooks."""
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from sarab import watch
from sarab.__main__ import main
from sarab.scan import Finding

TRICK = json.dumps({"Image": "C:\\invoice\u202efdp.exe"}) + "\n"


def finding(text="a|b=c\\d\ne\u202e"):
    return Finding("direction-in-program", "high", "line 1", "Image", text, False)


class CefTests(unittest.TestCase):
    def test_escaping_and_no_hidden_characters(self):
        line = watch.cef("logs|x.log", finding())
        self.assertTrue(line.startswith("CEF:0|MRJABERS|Sarab|"))
        self.assertEqual(line.split("|")[4:7], ["direction-in-program", "Direction character in a program name", "8"])
        self.assertIn("msg=a|b\\=c\\\\d[U+000A]e[U+202E]", line)          # reveal() spells out the newline
        self.assertIn("fname=logs|x.log", line)
        self.assertNotIn("\n", line)
        self.assertNotIn("\u202e", line)
        self.assertIn("cs3=T1036.002", line)

    def test_scan_format_cef(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.jsonl")
            log.write_text(TRICK, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                main(["scan", str(log), "--format", "cef"])
        self.assertEqual(out.getvalue().count("CEF:0|"), 1)


class FollowTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.log = Path(self.folder.name, "live.log")
        self.log.write_text(TRICK, encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def add(self, text):
        with open(self.log, "a", encoding="utf-8", newline="") as f:
            f.write(text)

    def test_only_new_lines_and_partial_lines_wait(self):
        follower = watch.Follower(self.log)
        self.assertEqual(list(follower.lines()), [])            # what was there before is skipped
        self.add('{"a": "half')
        self.assertEqual(list(follower.lines()), [])
        self.add(' done"}\n\n')
        self.assertEqual([n for n, _ in follower.lines()], [1])
        follower.file.close()

    def test_from_start(self):
        follower = watch.Follower(self.log, from_start=True)
        self.assertEqual(len(list(follower.lines())), 1)
        follower.file.close()

    def test_rotation_by_truncation(self):
        self.add(TRICK * 2)
        follower = watch.Follower(self.log, from_start=True)
        self.assertEqual(len(list(follower.lines())), 3)
        # copytruncate: the file is emptied and starts again, with less in it than what was read before
        with open(self.log, "w", encoding="utf-8", newline="") as f:
            f.write(TRICK)
        self.assertEqual([n for n, _ in follower.lines()], [1])
        follower.file.close()

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a file another program has open")
    def test_rotation_by_renaming(self):
        follower = watch.Follower(self.log, from_start=True)
        list(follower.lines())
        self.log.rename(self.log.with_suffix(".log.1"))
        self.log.write_text(TRICK * 3, encoding="utf-8")       # a new file with the same name
        self.assertEqual([n for n, _ in follower.lines()], [1, 2, 3])
        follower.file.close()

    def test_emptied_and_already_longer_than_before(self):
        follower = watch.Follower(self.log, from_start=True)
        self.assertEqual(len(list(follower.lines())), 1)
        self.log.write_text('{"a": "new"}\n' * 50, encoding="utf-8")
        self.assertEqual([n for n, _ in follower.lines()], list(range(1, 51)))
        self.add("last\n")
        self.assertEqual([n for n, _ in follower.lines()], [51])
        follower.file.close()

    def test_line_without_an_end_before_the_file_was_emptied(self):
        follower = watch.Follower(self.log)
        self.add("no end yet")
        self.assertEqual(list(follower.lines()), [])
        self.log.write_text("x\n", encoding="utf-8", newline="")
        self.assertEqual([line for _, line in follower.lines()], [b"no end yet", b"x"])
        follower.file.close()

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a file another program has open")
    def test_lines_written_just_before_and_while_the_file_is_gone(self):
        follower = watch.Follower(self.log)
        self.add("one\n")
        old = self.log.with_suffix(".log.1")
        self.log.rename(old)
        with open(old, "a", encoding="utf-8") as f:
            f.write("two\n")
        self.assertEqual([line for _, line in follower.lines()], [b"one", b"two"])
        with open(old, "a", encoding="utf-8") as f:
            f.write("three\n")
        self.log.write_text("four\n", encoding="utf-8")
        self.assertEqual([line for _, line in follower.lines()], [b"three", b"four"])
        follower.file.close()

    def test_check_line(self):
        self.assertEqual([f.check for f in watch.check_line("x.csv", 7, TRICK.encode())], ["direction-in-program"])
        self.assertEqual(watch.check_line("x", 1, b"plain text"), [])

    def test_command_with_syslog(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        port = server.getsockname()[1]
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            status = main(["watch", str(self.log), "--from-start", "--format", "json", "--syslog",
                           f"127.0.0.1:{port}", "--allow-private", "--interval", "0.05", "--stop-after", "0.3"])
        message = server.recv(70000).decode()
        server.close()
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out.getvalue())["check"], "direction-in-program")
        self.assertRegex(message, r"^<10>1 \d{4}-\d\d-\d\dT[\d:.]+Z \S+ sarab - - - CEF:0\|")

    def test_bad_targets(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["watch", str(self.log), "--syslog", "no-port", "--stop-after", "0.1"]), 2)
            self.assertEqual(main(["watch", str(self.log), "--webhook", "ftp://x", "--stop-after", "0.1"]), 2)
            self.assertEqual(main(["watch", str(self.log) + ".missing", "--stop-after", "0.1"]), 2)


class WebhookTests(unittest.TestCase):
    def test_messages_and_rate_limit(self):
        received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            hook = watch.Webhook(f"http://127.0.0.1:{server.server_port}/", per_minute=2, private=True)
            for _ in range(5):
                hook.send("a.log", finding())
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(len(received), 2)
        self.assertIn("Sarab HIGH: Direction character in a program name", received[0]["text"])
        self.assertIn("[U+202E]", received[0]["text"])
        self.assertNotIn("\u202e", received[0]["text"])
        self.assertEqual(hook.held, 3)

    def test_unreachable_webhook_does_not_stop_watching(self):
        hook = watch.Webhook("http://127.0.0.1:9/", private=True)
        with redirect_stderr(io.StringIO()) as err:
            hook.send("a.log", finding())
        self.assertIn("did not answer", err.getvalue())


if __name__ == "__main__":
    unittest.main()
