"""sarab watch --state: no line is lost and no finding is repeated when Sarab or the log starts again."""
import gzip
import io
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sarab import resume, watch
from sarab.__main__ import main

ROOT = Path(__file__).resolve().parent.parent


def trick(n):
    return json.dumps({"Image": f"C:\\n{n}n\u202efdp.exe"}) + "\n"


class Folder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.log, self.state = self.root / "app.log", self.root / "state.json"
        self.log.write_bytes(b"")

    def add(self, text, path=None):
        with open(path or self.log, "ab") as f:
            f.write(text.encode())

    def watch(self, *more, seconds="0.4"):
        """Runs the command. Returns the exit code, the numbers of the lines it reported, and what it said."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["watch", str(self.log), "--state", str(self.state), "--format", "json", "--interval", "0.02",
                         "--stop-after", seconds, *more])
        found = [int(json.loads(line)["text"].split("n")[1]) for line in out.getvalue().splitlines() if "\\\\n" in line]
        return code, found, err.getvalue()


class RestartTests(Folder):
    def watch(self, *more, seconds="0.1"):
        """Starts again until nothing new is found, because a busy computer may not get through in the time given."""
        code, found, said = super().watch(*more, seconds=seconds)
        now = found
        while now:
            again, now, text = super().watch(*more, seconds=seconds)
            code, found, said = max(code, again), found + now, said + text
        return code, found, said

    def test_goes_on_where_it_stopped(self):
        self.add(trick(1))
        self.assertEqual(self.watch("--from-start")[1], [1])
        self.add(trick(2) + trick(3))
        code, found, said = self.watch("--from-start")          # not from the start: the state file wins
        self.assertEqual((code, found), (0, [2, 3]))
        self.assertIn("from line 2", said)
        self.assertEqual(self.watch()[1], [])

    def test_what_was_there_before_the_first_start_is_skipped(self):
        self.add(trick(1))
        self.assertEqual(self.watch()[1], [])
        self.add(trick(2))
        self.assertEqual(self.watch()[1], [2])

    def test_a_line_written_right_after_the_first_message(self):
        """"Watching" was said before the log was opened, so a line written at that moment was skipped."""
        test = self

        class Said(io.StringIO):
            def write(self, text):
                if "Watching" in text:
                    test.add(trick(1))
                return super().write(text)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(Said()):
            main(["watch", str(self.log), "--format", "json", "--interval", "0.02", "--stop-after", "1"])
        self.assertEqual(len(out.getvalue().splitlines()), 1)

    def test_half_a_line_at_the_end(self):
        text = trick(1)
        self.assertEqual(self.watch()[1], [])
        self.add(text[:20])
        self.assertEqual(self.watch()[1], [])
        self.add(text[20:])
        self.assertEqual(self.watch()[1], [1])

    def test_every_way_to_rotate_while_sarab_is_stopped(self):
        def renamed():
            os.rename(self.log, self.root / "app.log.1")
            self.log.write_bytes(b"")

        def with_a_date():
            os.rename(self.log, self.root / "app-2026-12-30.log")
            self.log.write_bytes(b"")

        def packed():
            with gzip.open(self.root / "app.log.1.gz", "wb") as f:
                f.write(self.log.read_bytes())
            os.unlink(self.log)
            self.log.write_bytes(b"")

        def copied_and_emptied():
            shutil.copy(self.log, self.root / "app.log.1")
            with open(self.log, "wb"):
                pass

        for rotate in (renamed, with_a_date, packed, copied_and_emptied):
            with self.subTest(rotate.__name__):
                for path in self.root.iterdir():
                    path.unlink()
                self.log.write_bytes(b"")
                self.add(trick(1) + trick(2))
                self.assertEqual(self.watch("--from-start")[1], [1, 2])
                self.add(trick(3))                              # written while Sarab is stopped
                rotate()
                self.add(trick(4) * 1 + trick(5) + trick(6) + trick(7))     # the new file is already longer
                code, found, said = self.watch()
                self.assertEqual((code, found), (0, [3, 4, 5, 6, 7]))
                self.assertNotIn("may not have been checked", said)

    def test_rotated_more_than_once_while_stopped(self):
        self.add(trick(1))
        self.watch("--from-start")
        self.add(trick(2))
        os.rename(self.log, self.root / "app.log.2")
        self.add(trick(3), self.root / "app.log.1")
        self.add(trick(4).rstrip("\n"), self.root / "app.log.1")            # no line end: the file is complete now
        self.add(trick(5))
        for n, name in enumerate(("app.log.2", "app.log.1", "app.log")):
            os.utime(self.root / name, (1_800_000_000 + n, 1_800_000_000 + n))
        self.add("not a part of this log\n" + trick(9), self.root / "app.log.bak")
        self.add(trick(9), self.root / "application.log.1")
        self.assertEqual(self.watch()[1], [2, 3, 4, 5])
        self.assertEqual(self.watch()[1], [])

    def test_stopped_at_any_line_of_several_old_files(self):
        """A stop right between two old files used to skip the rest of them, or to read them all again."""
        self.add("one\n")
        spot = watch.Follower(self.log, True)
        list(spot.lines())
        spot.file.close()
        self.add("two\n")
        os.rename(self.log, self.root / "app.log.4")
        self.add("three\nfour", self.root / "app.log.3")
        self.add("", self.root / "app.log.2")
        with gzip.open(self.root / "app.log.1.gz", "wb") as f:
            f.write(b"five\nsix\n")
        self.add("seven\n")
        for year in (2001, 2100):                               # the clock of the log's computer may be wrong
            for n, name in enumerate(("app.log.4", "app.log.3", "app.log.2", "app.log.1.gz", "app.log")):
                written = (year - 1970) * 31_556_952 + n
                os.utime(self.root / name, (written, written))
            for stop in range(1, 7):
                with self.subTest(year=year, stop=stop):
                    place, read = spot.place(), []
                    for _ in range(20):                         # each start deals with this many lines at most
                        follower, dealt = watch.Follower(self.log, True, place), 0
                        for _, line in follower.lines():
                            if dealt == stop:
                                break
                            read.append(line.decode())
                            dealt += 1
                        place = follower.place()
                        follower.file.close()
                        self.assertFalse(follower.missed)
                    self.assertEqual(read, ["two", "three", "four", "five", "six", "seven"])

    def test_files_that_start_the_same(self):
        """Every day starts with the same line. Only that line was read when the log was rotated."""
        for live in (True, False):
            with self.subTest(live=live):
                for path in self.root.iterdir():
                    path.unlink()
                day = 1_798_000_000 * 10**9
                for n in (3, 2, 1):
                    old = self.root / f"app.log.{n}"
                    old.write_bytes(b"#start\nold %d\n" % n)
                    os.utime(old, ns=(day - n * 10**9, day - n * 10**9))
                self.log.write_bytes(b"")
                os.utime(self.log, ns=(day, day))
                follower = watch.Follower(self.log)
                self.add("#start\n")
                self.assertEqual([line for _, line in follower.lines()], [b"#start"])
                spot = follower.place()
                if not live:
                    follower.file.close()
                self.add("last\n")
                for n in (3, 2, 1):
                    (self.root / f"app.log.{n}").rename(self.root / f"app.log.{n + 1}")
                shutil.copy(self.log, self.root / "app.log.1")
                self.log.write_bytes(b"")
                self.add("new\n")
                follower = follower if live else watch.Follower(self.log, place=spot)
                self.assertEqual([line for _, line in follower.lines()], [b"last", b"new"])
                self.assertFalse(follower.missed)
                follower.file.close()

    def test_the_old_file_is_gone(self):
        self.add(trick(1))
        self.watch("--from-start")
        self.log.unlink()
        self.add(trick(2) + trick(3))
        self.add(trick(9), self.root / "app.log.1")             # looks like an old file, but has other content
        code, found, said = self.watch()
        self.assertEqual((code, found), (0, [2, 3]))
        self.assertIn("some lines may not have been checked", said)
        self.assertNotIn("some lines", self.watch()[2])

    def test_a_damaged_old_file(self):
        self.add(trick(1) * 300)
        self.watch("--from-start", seconds="1")
        self.add("".join(trick(random.Random(n).random()) for n in range(3000)))
        packed = gzip.compress(self.log.read_bytes())
        (self.root / "app.log.1.gz").write_bytes(packed[:len(packed) // 2])
        self.log.unlink()
        self.add(trick(2))
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = main(["watch", str(self.log), "--state", str(self.state), "--stop-after", "2"])
        self.assertEqual(code, 0)
        self.assertIn("n2n", out.getvalue())                    # what comes after the damage is still checked
        self.assertIn("is damaged", err.getvalue())


class StateFileTests(Folder):
    def test_nothing_is_kept_unless_asked(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["watch", str(self.log), "--stop-after", "0.05", "--interval", "0.02"])
        self.assertEqual([p.name for p in self.root.iterdir()], ["app.log"])

    def test_holds_no_text_from_the_log_when_nothing_waits(self):
        self.add('{"user": "huda", "Image": "C:\\\\a\u202efdp.exe"}\n')
        self.watch("--from-start")
        text = self.state.read_text(encoding="utf-8")
        for secret in ("huda", "fdp", "202e"):
            self.assertNotIn(secret, text)
        self.assertEqual(json.loads(text)["waiting"], {})
        if os.name != "nt":
            self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_wrong_files_are_refused(self):
        self.watch()
        good = json.loads(self.state.read_text(encoding="utf-8"))
        place = good["place"]
        for data, message in (("{", "cannot be read"), ("[" * 100_000, "cannot be read"), ("[]", "not a state file"),
                              ({**good, "version": 2}, "not a state file"), ({**good, "log": "/other"}, "another log"),
                              ({**good, "place": None}, "damaged"), ({**good, "waiting": {"webhook": [3]}}, "damaged"),
                              ({**good, "place": {**place, "position": -1}}, "damaged"),
                              ({**good, "place": {**place, "position": "0"}}, "damaged"),
                              ({**good, "place": {**place, "position": 10**30}}, "damaged"),
                              ({**good, "place": {**place, "before": 5}}, "damaged"),
                              ({**good, "place": {**place, "line": True}}, "damaged")):
            text = data if isinstance(data, str) else json.dumps(data)
            self.state.write_text(text, encoding="utf-8")
            with self.subTest(text[:80]):
                code, _, said = self.watch()
                self.assertEqual(code, 2)
                self.assertIn(message, said)
                self.assertEqual(self.state.read_text(encoding="utf-8"), text)      # never written over

    def test_a_state_file_that_cannot_be_written_does_not_stop_the_watching(self):
        self.add(trick(1))
        self.state = self.root / "no such folder" / "state.json"
        code, found, said = self.watch("--from-start")
        self.assertEqual((code, found), (0, [1]))
        self.assertEqual(said.count("could not be written"), 1)

    def test_findings_that_did_not_arrive_are_sent_after_the_restart(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]                           # closed again: nobody answers there now
        target = ("--syslog", f"tcp://127.0.0.1:{port}", "--allow-private")
        self.add(trick(1) + trick(2))
        code, found, said = self.watch("--from-start", *target, seconds="4")    # Windows needs 2 seconds to give up
        self.assertEqual((code, found), (0, [1, 2]))
        self.assertIn("2 findings wait for the syslog server", said)
        self.assertIn("2 findings", self.watch(*target)[2])     # still down: they stay
        monitor = self.root / "status.json"
        self.watch("--status-file", str(monitor))               # queued even with the destination disabled
        report = json.loads(monitor.read_bytes())
        self.assertEqual(report["delivery"]["syslog server"]["pending"], 2)
        self.assertNotIn("127.0.0.1", monitor.read_text(encoding="utf-8"))
        server = Lines(port)
        self.addCleanup(server.close)
        self.assertEqual(self.watch(*target, "--status-file", str(monitor))[1], [])
        self.assertEqual(server.wait(2), [1, 2])
        counts = json.loads(monitor.read_bytes())["delivery"]["syslog server"]
        self.assertEqual(counts, {"sent": 2, "lost": 0, "pending": 0, "rate_limited": 0})
        self.watch(*target)
        time.sleep(0.1)
        self.assertEqual(server.wait(2), [1, 2])


class Lines:
    """A syslog server on this computer that takes RFC 6587 messages (their length, a space, the message)."""

    def __init__(self, port=0):
        self.listener, self.found, self.open = socket.create_server(("127.0.0.1", port)), [], []
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                sock = self.listener.accept()[0]
            except OSError:
                return
            self.open.append(sock)
            threading.Thread(target=self._read, args=(sock,), daemon=True).start()

    def _read(self, sock):
        try:
            with sock, sock.makefile("rb") as f:
                while size := b"".join(iter(lambda: f.read(1).strip(), b"")):
                    self.found.append(f.read(int(size)).decode())
        except OSError:
            pass

    def hang_up(self):
        for sock in self.open:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.open = []

    def wait(self, count):
        end = time.monotonic() + 10
        while len(self.found) < count and time.monotonic() < end:
            time.sleep(0.01)
        return [int(line.split("msg=")[1].split("n")[1]) for line in self.found]

    def close(self):
        self.listener.close()
        self.hang_up()


class SinkTests(Folder):
    """The whole program with real servers on this computer."""

    def start(self, *more):
        p = subprocess.Popen([sys.executable, "-m", "sarab", "watch", str(self.log), "--state", str(self.state), "--interval",
                              "0.02", "--format", "cef", *more], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, encoding="utf-8")
        limit = threading.Timer(60, p.kill)                     # so a mistake cannot make the tests wait forever
        limit.start()
        self.addCleanup(lambda: (limit.cancel(), p.kill(), p.communicate()))
        self.assertIn("Watching", p.stderr.readline())
        return p

    def test_a_server_that_hangs_up_loses_nothing(self):
        server = Lines()
        self.addCleanup(server.close)
        syslog = watch.Syslog(f"tcp://127.0.0.1:{server.port}", private=True)
        for n in range(1, 6):
            finding = watch.check_line("a", n, trick(n).encode())[0]
            syslog.send(watch.cef("a", finding), "high")
            self.assertEqual(server.wait(n), list(range(1, n + 1)))
            server.hang_up()
            time.sleep(0.05)                                    # until this side has heard of it
        syslog.close()

    def test_plain_tcp_only_inside_your_own_network(self):
        with self.assertRaisesRegex(ValueError, "without encryption"):
            watch.Syslog("tcp://8.8.8.8:514", private=True)
        with self.assertRaisesRegex(ValueError, "--allow-private"):
            watch.Syslog("tcp://10.0.0.5:514")

    def test_killed_and_started_again(self):
        """Killed without a warning, 4 times, while lines are written."""
        server = Lines()
        self.addCleanup(server.close)
        last = 0
        self.watch()                                            # makes the state file: every line after this counts
        for _ in range(4):
            p = self.start("--syslog", f"tcp://127.0.0.1:{server.port}", "--allow-private")
            for _ in range(5):
                last += 1
                self.add(trick(last))
                time.sleep(0.01)
            server.wait(last)
            time.sleep(0.2)                                     # its place is written after the finding was sent
            p.kill()
            p.wait()
            last += 1
            self.add(trick(last))                               # written while nobody watches
        self.start("--syslog", f"tcp://127.0.0.1:{server.port}", "--allow-private")
        self.assertEqual(server.wait(last), list(range(1, last + 1)))

    @unittest.skipIf(os.name == "nt", "Windows has no signal that asks a program to end")
    def test_a_service_manager_can_stop_it(self):
        p = self.start()
        self.add(trick(1))
        self.assertIn("CEF:0", p.stdout.readline())
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["place"]["line"], 1)


class AnyOrderTests(Folder):
    """Writing, rotating, stopping and starting in a random order: every line exactly once, in the right order."""

    def rotate(self, live, rng):
        files = sorted(self.root.glob("app.log.*"), key=lambda p: -int(p.name.split(".")[2]))
        for path in files:
            parts = path.name.split(".")
            parts[2] = str(int(parts[2]) + 1)
            path.rename(self.root / ".".join(parts))
        first = self.root / "app.log.1"
        how = rng.choice(("copy", "copy") if live and os.name == "nt" else ("copy", "rename", "pack"))
        if how == "rename":
            self.log.rename(first)
            self.log.write_bytes(b"")
        elif how == "copy" or live:
            shutil.copy(self.log, first)
            with open(self.log, "wb"):
                pass
        else:
            with gzip.open(str(first) + ".gz", "wb") as f:
                f.write(self.log.read_bytes())
            self.log.unlink()
            self.log.write_bytes(b"")
        self.stamp(min(self.root.glob("app.log.*"), key=lambda p: int(p.name.split(".")[2])))
        self.stamp(self.log)

    def stamp(self, path):
        self.now += 1000                                        # the real clock is too coarse for this speed
        os.utime(path, ns=(self.now, self.now))

    def read(self, follower, rng, seen):
        """Reads what is new. Sometimes stops at a line, as at the end of the program. Returns the follower or None."""
        stop = rng.choice((None, None, None, 0, 1, 2))
        for n, (_, line) in enumerate(follower.lines()):
            if n == stop:
                self.spot = follower.place()                    # this line was not dealt with
                follower.file.close()
                return None
            seen.append(line)
        return follower

    def test_every_line_once(self):
        for start in (1_000_000_000, 1_798_000_000, 4_000_000_000):         # the clock of the files can be wrong
            with self.subTest(start=start):
                self.now = start * 10**9
                self.any_order()

    def any_order(self):
        for seed in range(int(os.environ.get("SARAB_FUZZ", 1)) * 100):
            rng, written, seen = random.Random(seed), 0, []
            for path in self.root.iterdir():
                path.unlink()
            self.log.write_bytes(b"")
            self.stamp(self.log)
            follower, half = watch.Follower(self.log), ""
            for _ in range(rng.randrange(5, 30)):
                do = rng.choice(("write", "write", "write", "read", "read", "rotate", "restart"))
                if do == "write":
                    text = half
                    for _ in range(rng.randrange(1, 4)):
                        written += 1
                        text += f"line {written} " + "x" * rng.choice((0, 5, 400)) + "\n"
                    cut = rng.choice((0, 0, 3))
                    self.add(text[len(half):len(text) - cut] if cut else text[len(half):])
                    half = text[text.rfind("\n", 0, -1) + 1:len(text) - cut] if cut else ""
                    if cut:                                     # the rest of the line comes at once with the next step
                        self.add(text[len(text) - cut:])
                        half = ""
                    self.stamp(self.log)
                elif do == "read" and follower:
                    follower = self.read(follower, rng, seen)
                elif do == "rotate":
                    self.rotate(follower is not None, rng)
                    if follower:                                # two rotations between two looks are not possible live
                        follower = self.read(follower, rng, seen)
                elif do == "restart":
                    if follower:
                        self.spot = follower.place()
                        follower.file.close()
                        follower = None
                    else:
                        follower = watch.Follower(self.log, place=self.spot)
                        self.assertFalse(follower.missed, seed)
                        follower = self.read(follower, rng, seen)           # follow() reads at once, too
            follower = follower or watch.Follower(self.log, place=self.spot)
            seen += [line for _, line in follower.lines()]
            follower.file.close()
            self.assertEqual([int(line.split()[1]) for line in seen], list(range(1, written + 1)), f"seed {seed}")

    def test_place_after_a_very_long_line(self):
        long = "y" * (3 * watch.MAX_LINE)
        self.add(long)
        follower = watch.Follower(self.log, from_start=True)
        self.assertEqual({n for n, _ in follower.lines()}, {1})
        spot = follower.place()
        follower.file.close()
        self.assertGreater(spot["position"], 2 * watch.MAX_LINE)
        self.add("z\nnext\n")
        follower = watch.Follower(self.log, place=spot)
        lines = list(follower.lines())
        follower.file.close()
        self.assertEqual((lines[-2][0], lines[-2][1][-2:], lines[-1]), (1, b"yz", (2, b"next")))

    def test_names_of_rotated_files(self):
        for name in ("app.log.1", "app.log.2.gz", "app.log-20261230", "app-2026-12-30.log", "app.1.log", "app.log.2026-12-30T10"):
            (self.root / name).write_text("x")
        for name in ("app.log.bak", "app.log.swp", "app.logs", "apps.log.1", "app.err.log", "app.log.1.zip", "my-app.log.1"):
            (self.root / name).write_text("x")
        self.assertEqual({Path(p).name for p in resume.older(self.log)},
                         {"app.log.1", "app.log.2.gz", "app.log-20261230", "app-2026-12-30.log", "app.1.log",
                          "app.log.2026-12-30T10"})


if __name__ == "__main__":
    unittest.main()
