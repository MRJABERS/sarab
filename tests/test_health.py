"""What sarab watch says about itself: nothing that was not checked may stay unnoticed."""
import gzip
import io
import json
import os
import random
import re
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from sarab import watch
from sarab.__main__ import main

TRICK = json.dumps({"Image": "C:\\Temp\\invoice\u202efdp.exe"}) + "\n"
DAY = 86_400 * 10**9


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class LogFolder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.log = self.root / "app.log"
        self.log.write_bytes(b"")

    def add(self, text):
        with open(self.log, "a", encoding="utf-8", newline="") as f:
            f.write(text)


class HealthTests(LogFolder):
    def run_watch(self, *options, seconds="0.05"):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["watch", str(self.log), "--interval", "0.01", "--stop-after", seconds, *options])
        return code, out.getvalue(), err.getvalue()

    def follow(self, rounds, health):
        """follow() that stops after some looks at the log, with something done before each of them."""
        steps, left = iter(rounds), [len(rounds)]

        def sleep(_):
            left[0] -= 1
            if left[0]:
                next(steps)()
        next(steps)()
        found, err = [], io.StringIO()
        with mock.patch.object(watch.time, "sleep", sleep), redirect_stderr(err):
            watch.follow(self.log, found.append, True, stop=lambda: not left[0], health=health)
        return found, err.getvalue()

    def test_the_end_says_what_was_done(self):
        self.add("a\n" + TRICK + "b\n")
        code, _, err = self.run_watch("--from-start")
        self.assertEqual(code, 0)
        self.assertRegex(err, r"\d{4}-\d\d-\d\dT[\d:]{8}Z .*app\.log: stopped: running \d+ seconds, 3 lines checked, 0 lines "
                              r"not checked, 1 findings, 0 bytes behind, log replaced 0 times, 0 possible gaps\n")

    def test_half_a_line_at_the_end_is_named(self):
        self.add("a\nhalf")
        self.assertIn("the last line has no end yet, so its 4 bytes were not checked", self.run_watch("--from-start")[2])

    def test_a_line_that_breaks_a_check_is_counted_and_the_next_one_is_read(self):
        self.add("bad one\n" * 25 + TRICK)
        real = watch.read_line

        def broken(line, encoding=None):
            if line.startswith(b"bad"):
                raise RecursionError("too\x1b[2J deep")
            return real(line, encoding)
        health = watch.Health(self.log, 0)
        with mock.patch.object(watch, "read_line", broken):
            found, err = self.follow([lambda: None], health)
        self.assertEqual((len(found), health.checked, health.failed), (1, 1, 25))
        self.assertEqual(err.count("could not be checked"), 20)
        self.assertIn("line 20 could not be checked (RecursionError: too[U+001B][2J deep). Look at it by hand. More of these", err)
        self.assertIn("25 lines not checked", health.text())

    def test_the_heartbeat_comes_on_time(self):
        clock, told = Clock(), []
        health = watch.Health(self.log, 100, tell=told.append, clock=clock)

        def later():
            clock.now += 60
        _, err = self.follow([lambda: self.add(TRICK), later, later, later, later], health)
        self.assertEqual(err.count("still watching: running"), 2)
        self.assertEqual(len(told), 2)
        self.assertIn("1 lines checked, 0 lines not checked, 1 findings", told[0])

    def test_a_log_that_is_gone_is_named_once_and_so_is_its_return(self):
        clock = Clock()
        health = watch.Health(self.log, 0, clock=clock)
        real, gone = os.stat, [False]

        def stat(path, *a, **k):
            if gone[0] and str(path) == str(self.log):
                raise FileNotFoundError(2, "No such file or directory")
            return real(path, *a, **k)

        def go():
            gone[0] = True

        def wait():
            clock.now += 40

        def back():
            gone[0] = False
            self.add(TRICK)
        texts = []
        with mock.patch.object(watch.os, "stat", stat):
            found, err = self.follow([go, wait, wait, lambda: texts.append(health.text()), wait, back], health)
        self.assertEqual(err.count("the log cannot be opened (No such file or directory)"), 1)
        self.assertEqual(err.count("the log is back."), 1)
        self.assertIn("THE LOG CANNOT BE OPENED", texts[0])
        self.assertEqual(len(found), 1)

    def test_a_short_absence_is_normal(self):
        health, follower = watch.Health(self.log, 0, clock=Clock()), mock.Mock(away="gone")
        health.follower = follower
        err = io.StringIO()
        with redirect_stderr(err):
            health.look()
            health.clock.now = 30
            health.look()
            follower.away = ""
            health.look()
        self.assertEqual(err.getvalue(), "")

    def test_the_siem_gets_a_heartbeat_only_if_asked(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(5)
            to = ["--syslog", f"127.0.0.1:{server.getsockname()[1]}", "--allow-private"]
            self.run_watch(*to, "--heartbeat", "1", seconds="1.2")
            message = server.recv(65535).decode()
            self.assertRegex(message, r"^<14>1 .*CEF:0\|MRJABERS\|Sarab\|[^|]+\|heartbeat\|Sarab is watching\|0\|msg=running")
            self.run_watch(*to)
            server.setblocking(False)
            self.assertRaises(BlockingIOError, server.recv, 65535)

    def test_numbers_that_make_no_sense(self):
        for value in ("-1", "0.5", "nan", "inf", "604801"):
            code, _, err = self.run_watch("--heartbeat", value)
            self.assertEqual(code, 2, value)
            self.assertIn("--heartbeat takes 0, or 1 to 604800", err)

    def test_chat_messages_over_the_limit_are_named_at_the_end(self):
        hook = watch.Webhook("https://hooks.example.com/x", per_minute=2, clock=Clock())
        hook.deliver = lambda message: None
        finding = watch.check_line("a", 1, TRICK.encode())[0]
        for _ in range(5):
            hook.send("a", finding)
        self.assertEqual(hook.health(), "webhook: 2 sent, 0 waiting, 0 lost, 3 not posted (more than 2 a minute)")
        err = io.StringIO()
        with redirect_stderr(err):
            hook.close()
        self.assertIn("3 more findings were not posted to the webhook", err.getvalue())


class ManyDaysTests(LogFolder):
    """Thirty days with a rotation every night, the way logrotate does it: dates in the names, packed the next night, the
    oldest deleted after a week. Lines arrive in halves, also over a rotation, and Sarab stops for up to two days."""

    def night(self, day, rng):
        dated = self.root / f"app.log-202612{day:02}"
        for old in self.root.glob("app.log-????????"):
            with gzip.open(f"{old}.gz", "wb") as f:
                f.write(old.read_bytes())
            written = old.stat().st_mtime_ns
            os.utime(f"{old}.gz", ns=(written, written))
            old.unlink()
        for old in sorted(self.root.glob("app.log-*"))[:-7]:
            old.unlink()
        copy = self.follower is not None and os.name == "nt" or rng.random() < 0.5
        if copy:                                        # copytruncate, and the only way on Windows while it is open
            dated.write_bytes(self.log.read_bytes())
            self.log.write_bytes(b"")
        else:
            self.log.rename(dated)
            self.log.write_bytes(b"")
        self.stamp(dated)
        self.stamp(self.log)

    def stamp(self, path):
        self.now += 10**9                               # the simulated clock never stands still, like a real one
        os.utime(path, ns=(self.now, self.now))

    def look(self):
        for number, line in self.follower.lines():
            self.assertTrue(line.endswith(b"."), line)
            self.seen.append(int(re.match(rb"line (\d+) ", line)[1]))
            self.numbers.append(number)

    def test_every_line_once_for_thirty_days(self):
        for seed in range(10):
            with self.subTest(seed=seed):
                for path in self.root.iterdir():
                    path.unlink()
                self.log.write_bytes(b"")
                rng, self.now, self.seen, self.numbers = random.Random(seed), 1_796_000_000 * 10**9, [], []
                self.follower, written, down = watch.Follower(self.log), 0, 0
                for day in range(1, 31):
                    for _ in range(rng.randrange(1, 5)):
                        written += 1
                        line = f"line {written} {'x' * rng.choice((1, 90, 3000))}.\n"
                        cut = rng.randrange(len(line))
                        self.add(line[:cut])
                        if self.follower:
                            self.look()
                        self.add(line[cut:])
                        self.stamp(self.log)
                    if self.follower and rng.random() < 0.3:
                        self.look()
                        spot, down = self.follower.place(), rng.choice((0, 1, 2))
                        self.follower.file.close()
                        self.follower = None
                    self.now += DAY
                    self.night(day, rng)
                    if self.follower:
                        self.look()
                    elif down:
                        down -= 1
                    else:
                        self.follower = watch.Follower(self.log, place=spot)
                        self.assertFalse(self.follower.missed)
                        self.look()
                if not self.follower:
                    self.follower = watch.Follower(self.log, place=spot)
                self.look()
                self.assertFalse(self.follower.missed)
                self.follower.file.close()
                self.assertEqual(self.seen, list(range(1, written + 1)))


if __name__ == "__main__":
    unittest.main()
