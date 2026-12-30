"""Log files that are damaged, strange, or written by an attacker. None of them may stop Sarab, and
none may hide what is next to it. Most of these are real mistakes that were found and fixed."""
import contextlib
import gzip
import io
import json
import os
import random
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sarab import allow, batch, code, config, output, watch
from sarab.__main__ import main
from sarab.checks import BY_ID, CHECKS
from sarab.display import on_screen, pieces, reveal
from sarab.readers import ReadError, read
from sarab.scan import _checks_for, check_text, scan

EVIL = "invoice\u202efdp.exe"
ROOT = Path(__file__).resolve().parent.parent


def found(data, name="a.log", encoding=None):
    data = data if isinstance(data, bytes) else data.encode()
    return sum(scan(read(io.BytesIO(data), name, encoding)).checks.values())


def ids(text):
    return [c.id for c, _, _ in check_text(text)]


def quiet(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = main(args)
    return status, out.getvalue(), err.getvalue()


class HidingTests(unittest.TestCase):
    """Ways to keep something in a log from being checked."""

    def test_one_zero_byte_does_not_hide_the_log(self):
        # A port scanner can put zero bytes in any web log. Sarab used to call the whole log binary.
        self.assertEqual(found(b'"GET /\x16\x03\x01\x00\x00" 400\n' * 3 + f"run {EVIL}\n".encode()), 1)

    def test_repeated_json_names_are_all_checked(self):
        self.assertEqual(found(json.dumps({"a": EVIL})[:-1] + ', "a": "ok"}'), 1)
        self.assertEqual(found('{"x": {"b": "' + EVIL + '"}, "x.b": "ok"}'), 1)

    def test_extra_csv_values_are_checked(self):
        self.assertEqual(found(f"user,cmd\nhuda,ls,{EVIL}\n", "a.csv"), 1)
        self.assertEqual(found(f"cmd,cmd\n{EVIL},ls\n", "a.csv"), 1)

    def test_a_bad_csv_line_does_not_stop_the_rest(self):
        self.assertEqual(found(f"user,cmd\nhu\rda,ls\nomar,{EVIL}\n", "a.csv"), 2)      # and the stray \r is noticed

    def test_deep_json_is_still_checked(self):
        for depth in (60, 100_000):
            line = '{"a":' * depth + json.dumps(EVIL) + "}" * depth
            with self.subTest(depth):
                self.assertEqual(found(line + "\n" + json.dumps({"b": EVIL})), 2)

    def test_broken_json_files_are_checked_as_text(self):
        self.assertEqual(found('[\n{"a": "x"},\n{"a": ' + json.dumps(EVIL) + ",,\n", "a.json"), 1)

    def test_a_json_line_with_text_after_it_is_counted_once(self):
        self.assertEqual(found('{"a": "x"} ' + EVIL), 1)

    def test_text_coded_twice(self):
        for text in ("GET /invoice%25E2%2580%25AEfdp.exe", r"invoice\\u202efdp.exe", "invoice&#x202E;fdp.exe",
                     "invoice&#8238;fdp.exe", r'"GET /invoice\xe2\x80\xaefdp.exe"', r"GET /%5Cu202efdp.exe"):
            with self.subTest(text):
                self.assertEqual(ids(text), ["direction-in-program"])

    def test_audit_commands_are_put_together(self):
        port = "٤٤٤٤".encode().hex().upper()
        self.assertEqual(ids(f'type=EXECVE msg=audit(1.0:1): argc=4 a0="nc" a1="-l" a2="-p" a3={port}'), ["arabic-port"])
        spaced = '"تقرير ٢٠٢٦"'.strip('"').encode().hex().upper()                        # one name, not two
        self.assertEqual(ids(f'type=EXECVE msg=audit(1.0:1): argc=3 a0="cp" a1={spaced} a2="/backup"'), [])

    def test_utf16_without_its_mark(self):
        for encoding in ("utf-16-le", "utf-16-be"):
            self.assertEqual(found(f"first line\nrun {EVIL}\n".encode(encoding)), 1)

    def test_fake_addresses_with_endings_that_are_also_programs(self):
        self.assertIn("fake-domain", ids("see https://p\u0430ypal.sh/login"))


class RealLogTests(unittest.TestCase):
    """What two public collections of real logs, about 2 million records, taught Sarab."""

    def test_dates_written_by_windows_are_normal(self):
        for text in ("The system time has changed to \u200e2022\u200e-\u200e08\u200e-\u200e04T02:30:05.622Z.",
                     "Process Creation Time:\t\u200e2020\u200e-\u200e09\u200e-\u200e14T10:00:00Z\r\n",
                     "\u200e8/\u200e4/\u200e2022 \u200f\u200e2:30:05 \u200ePM",
                     "\u200eFri\u200e, \u200eMay \u200e01 \u200e20, 11:20:12 PM"):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])

    def test_odd_line_ends_in_scripts_are_normal(self):
        for text in ('value="[Enter]\r"\r\nnext', "Function a(b)\r\\n  Dim c\r\\n", "done\r"):
            with self.subTest(ascii(text)):
                self.assertEqual(ids(text), [])
        self.assertEqual(ids('evil.exe\r"ls" -la'), ["overwritten-line"])

    def test_marks_that_touch_words_still_count(self):
        for text in ("report\u200f 12", "\u200eadmin", "user \u200e= root", "2022\u200eadmin", "Nikto/\u200e2.5", "10\u200e5", "x \u2066 y"):
            with self.subTest(ascii(text)):
                self.assertEqual(len(ids(text)), 1)


class DamagedFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_cut_off_gzip_keeps_what_was_found(self):
        lines = f"run {EVIL}\n" + "".join(f"{random.Random(i).random()}\n" for i in range(50_000))
        whole = gzip.compress(lines.encode())
        damaged = bytearray(whole)
        damaged[len(whole) // 2:len(whole) // 2 + 50] = b"\xff" * 50
        for name, data in (("cut.log.gz", whole[:len(whole) // 2]), ("bad.log.gz", bytes(damaged))):
            with self.subTest(name):
                path = self.folder / name
                path.write_bytes(data)
                _, report, error = batch.scan_file(str(path))
                self.assertEqual(report.checks["direction-in-program"], 1)
                self.assertTrue(error)
                status, out, err = quiet(["scan", str(path)])
                self.assertEqual(status, 2)
                self.assertIn("Direction character", out)
                self.assertIn(name, err)

    def test_damaged_evtx_records_are_skipped(self):
        class Parser:
            def __init__(self, _):
                pass

            def records_json(self):
                good = {"event_record_id": 1, "data": json.dumps({"Event": {"Image": EVIL}})}

                class Records:
                    left = [good, RuntimeError("bad record"), {"event_record_id": 3, "data": "{broken " + EVIL}, good]

                    def __iter__(self):
                        return self

                    def __next__(self):
                        if not self.left:
                            raise StopIteration
                        item = self.left.pop(0)
                        if isinstance(item, Exception):
                            raise item
                        return item
                return Records()

        with mock.patch.dict(sys.modules, {"evtx": mock.Mock(PyEvtxParser=Parser)}):
            report = scan(read(io.BytesIO(b"ElfFile\x00"), "a.evtx"))
        self.assertEqual(report.checks["direction-in-program"], 3)
        self.assertIn("1 damaged", report.problem)

    def test_a_bug_on_one_file_does_not_stop_the_others(self):
        a, b = self.folder / "a.log", self.folder / "b.log"
        for path in (a, b):
            path.write_text(EVIL, encoding="utf-8")
        real = batch.read

        def broken(stream, name, encoding):
            if name.endswith("a.log"):
                raise KeyError("oops")
            return real(stream, name, encoding)
        with mock.patch.object(batch, "read", broken):
            results = batch.scan_files([str(a), str(b)])
        self.assertIn("please report it", results[0][2])
        self.assertEqual(results[1][1].total, 1)

    @unittest.skipUnless(os.name == "nt", "only Windows antivirus does this")
    def test_files_blocked_by_antivirus_get_a_clear_message(self):
        with mock.patch.object(batch, "open_log", side_effect=OSError(22, "Invalid argument")):
            self.assertIn("Antivirus", batch.scan_file("a.log")[2])

    def test_common_log_names_are_found(self):
        names = ["app.log-20261229", "syslog", "syslog.1", "messages", "access_log", "access_log.3.gz", "secure"]
        for name in [*names, "photo.jpg", "notes.md"]:
            (self.folder / name).write_bytes(b"x")
        self.assertEqual(sorted(Path(p).name for p in batch.expand([str(self.folder)])), sorted(names))

    def test_problems_outside_sarab_give_a_message(self):
        log = self.folder / "a.log"
        log.write_text("x", encoding="utf-8")
        status, _, err = quiet(["scan", str(log), "--out", str(self.folder / "missing" / "x.txt")])
        self.assertEqual(status, 2)
        self.assertTrue(err.startswith("sarab: "))

    def test_bad_settings_files(self):
        path = self.folder / "x.toml"
        for data in (b"\xff\xfe\x00", b"allow = 5", b"check = 5", b'allow = "x"', b"[[allow]]\ncheck = 5\nreason='x'",
                     b"[[allow]]\ncheck = [[1]]\nreason='x'", b"[[check]]\nid = 5", b"[code]\nexclude = [1]",
                     b"[scan]\nlimit = true", b"\x00", b"[[allow]]\ntext = 1979-05-27\nreason = 1"):
            path.write_bytes(data)
            for load, error in ((allow.load, allow.AllowError), (config.load, config.ConfigError)):
                with self.subTest(data), contextlib.suppress(error):
                    load(path)

    def test_source_code_in_utf16_and_with_a_zero_byte(self):
        (self.folder / "a.py").write_bytes("x = 1 # \u202e\n".encode("utf-16"))
        (self.folder / "b.py").write_bytes(b"# \x00\n" + b"y = 1\n" * 50 + "z = 1 # \u202e\n".encode())
        (self.folder / "c.png").write_bytes(b"\x89PNG\r\n" + bytes(500))
        results, read_count, skipped = code.scan_code([self.folder])
        self.assertEqual([len(r.findings) for _, r in results], [1, 1])
        self.assertEqual((read_count, [Path(s).name for s in skipped]), (2, ["c.png"]))

    def test_source_code_line_numbers_match_an_editor(self):
        report = code.check_file("a\x0cb\u2028c\r\nd\u202e\n")
        self.assertEqual(report.findings[0].where, "line 2")

    def test_file_names_cannot_control_the_terminal(self):
        path = "logs/\x1b[2Kfake.log"
        with mock.patch.object(batch, "expand", return_value=[path]), \
                mock.patch.object(batch, "scan_files", return_value=[(path, scan([("line 1", {"x": "a"})]), None)]):
            _, out, _ = quiet(["scan", path])
        self.assertNotIn("\x1b", out)


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name, "live.log")
        self.log.write_bytes(b"start\n")

    def tearDown(self):
        self.tmp.cleanup()

    @unittest.skipIf(os.name == "nt", "Windows does not let an open log be renamed")
    def test_lines_written_just_before_rotation_are_not_lost(self):
        follower = watch.Follower(self.log)
        with open(self.log, "ab") as f:
            f.write(b"last words, no newline")
        self.log.rename(self.log.with_suffix(".log.1"))
        self.log.write_bytes(b"new\n")
        self.assertEqual([line for _, line in follower.lines()], [b"last words, no newline", b"new"])
        follower.file.close()

    def test_network_problems_do_not_stop_the_watch(self):
        finding = scan([("line 1", {"x": EVIL})]).findings[0]
        sender = watch.Syslog("127.0.0.1:9", private=True)
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("no such host")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            sender.send("x", "high")
        self.assertIn("syslog server did not answer (no such host)", err.getvalue())
        self.assertEqual(len(sender.line), 1)                       # kept, to try again
        with contextlib.redirect_stderr(io.StringIO()) as err:
            watch.Webhook("http://127.0.0.1:9/", private=True).send("a.log", finding)
        self.assertIn("webhook did not answer", err.getvalue())
        with self.assertRaises(ValueError):                         # wrong from the start: said at the start
            watch.Webhook("http://bad host/")

    def test_log_text_cannot_call_everyone_in_slack(self):
        finding = scan([("line 1", {"x": f"<!channel> {EVIL}"})]).findings[0]
        hook = watch.Webhook("http://127.0.0.1/", private=True)
        with mock.patch.object(hook.poster, "post", return_value=None) as post:
            hook.send("a.log", finding)
        self.assertIn(b"&lt;!channel&gt;", post.call_args[0][0])
        self.assertNotIn(b"<!channel>", post.call_args[0][0])

    def test_utf16_logs_are_refused_clearly(self):
        self.log.write_bytes("x\n".encode("utf-16"))
        status, _, err = quiet(["watch", str(self.log), "--stop-after", "0.1"])
        self.assertEqual(status, 2)
        self.assertIn("UTF-16", err)


class WebPageTests(unittest.TestCase):
    def test_half_an_emoji_does_not_break_the_page(self):
        from sarab.web import result
        shown = result(read(io.BytesIO(json.dumps({"a": "\\ud83d " + EVIL}).replace("\\\\u", "\\u").encode()), "a.json"))
        self.assertEqual(shown["findings"][0]["screen"].count("\ufffd"), 1)
        json.dumps(shown, ensure_ascii=False).encode("utf-8", "replace")


class FuzzTests(unittest.TestCase):
    """Random damage. The seed is fixed, so a failure can be repeated. SARAB_FUZZ=100 runs 100 times more."""
    ROUNDS = int(os.environ.get("SARAB_FUZZ", "1"))
    PARTS = [EVIL, "mimi\u200ckatz", "\x1b[2K\r", "%E2%80%AE", "%25", "\\u202e", "\\xe2\\x80", "&#x202e;", "&#99999999;",
             "\ud800", "\U000e0041", "\x00", "\u0661.\u0662.\u0663.\u0664", "xn--80ak6aa92e.com", "xn--\u0661", '"', "'", "{", "}", "[", "]",
             ",", ":", "\\", "\n", "\r", "\t", "=", "|", "<", ">", "&", "a0=", "type=EXECVE", "D9A4", "copy ", "الرواتب ", "A" * 300,
             "\u202e" * 50, "powershell", " \u2014e", "1e999", "-", "\ufeff", "null", "http://", "\uff41", "\u0665"]

    def test_random_text_never_breaks_anything(self):
        rnd = random.Random(2026)
        for _ in range(1500 * self.ROUNDS):
            text = "".join(rnd.choices(self.PARTS, k=rnd.randint(1, 14)))
            report = scan([("line 1", {text: text, "x": text})])
            with self.subTest(ascii(text)):
                self.assertTrue(reveal(text).isprintable())
                on_screen(text)
                pieces(text)
                results = [(text, report)]
                for write in (output.json_lines, output.csv_text, output.sarif, output.cef_lines, output.html_report,
                              allow.baseline):
                    written = write(results).encode("utf-8", "strict")
                    self.assertNotIn(b"\x1b", written)
                    self.assertNotIn("\u202e".encode(), written)

    def test_skipping_checks_for_speed_changes_nothing(self):
        rnd = random.Random(5)
        parts = [p for p in self.PARTS if p.isascii()] + [" " * 12, ".exe", "\r\n", "\x08", "\x9b", "\x1b]", "a"]
        for _ in range(3000 * self.ROUNDS):
            text = "".join(rnd.choices(parts, k=rnd.randint(1, 10)))
            fast = {c.id for c in _checks_for(text) if c.find(text)}
            with self.subTest(ascii(text)):
                self.assertEqual(fast, {c.id for c in CHECKS if c.find(text)})

    def test_random_files_never_break_the_readers(self):
        rnd = random.Random(7)
        good = [json.dumps([{"a": EVIL, "b": [1, None, {"c": "x"}]}] * 5, indent=1).encode(),
                (json.dumps({"a": EVIL}) + "\n").encode() * 20, f'user,cmd\n"huda","{EVIL}"\n'.encode() * 20,
                f"line {EVIL}\n".encode("utf-16"), f"line {EVIL}\n".encode() * 20, gzip.compress(b"x" * 500),
                bytes(range(256)) * 4]
        for _ in range(1500 * self.ROUNDS):
            data = bytearray(rnd.choice(good))
            for _ in range(rnd.randint(0, 12)):
                at, size = rnd.randrange(len(data) + 1), rnd.randint(0, 9)
                data[at:at + rnd.choice((0, size))] = rnd.choice((rnd.randbytes(size), b"\x00", b'"', b"\n", b"{", b"[", b"\r", b""))
            name = rnd.choice(("a.log", "a.json", "a.csv", "a.evtx", "a"))
            encoding = rnd.choice((None, None, None, "cp1256", "utf-16", "latin-1"))
            with self.subTest(name=name, encoding=encoding, data=bytes(data[:80])), contextlib.suppress(ReadError):
                scan(read(io.BytesIO(bytes(data)), name, encoding))

    def test_no_repeated_text_is_slow(self):
        # Every part and pair of parts, repeated to 40,000 characters: the way to make a bad pattern hang.
        rnd = random.Random(3)
        texts = [(p * 40_000)[:40_000] for p in self.PARTS]
        texts += [((a + b) * 40_000)[:40_000] for a, b in (rnd.sample(self.PARTS, 2) for _ in range(40 * self.ROUNDS))]
        for text in texts:
            start = time.perf_counter()
            check_text(text)
            with self.subTest(ascii(text[:30])):
                self.assertLess(time.perf_counter() - start, 3)

    def test_allow_files_made_from_findings_can_be_read_back(self):
        rnd = random.Random(11)
        for _ in range(30 * self.ROUNDS):
            text = "".join(rnd.choices(self.PARTS, k=8))
            report = scan([("line 1", {"field\x00\n\x7f": text})])
            with tempfile.TemporaryDirectory() as tmp, self.subTest(ascii(text)):
                path = Path(tmp, "allow.toml")
                path.write_text(allow.baseline([("a", report)]), encoding="utf-8")
                rules = allow.load(path)
                for finding in report.findings:
                    self.assertTrue(allow.reason(rules, finding, "a"))

    def test_allow_entries_for_lists_match(self):
        report = scan(read(io.BytesIO(json.dumps({"args": ["x", EVIL]}).encode()), "a.json"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "allow.toml")
            path.write_text(allow.baseline([("a", report)]), encoding="utf-8")
            self.assertTrue(allow.reason(allow.load(path), report.findings[0], "a"))

    def test_every_check_has_been_seen_by_the_fuzzer(self):
        rnd = random.Random(2026)
        seen = set()
        for _ in range(1500):
            seen |= set(ids("".join(rnd.choices(self.PARTS, k=rnd.randint(1, 14)))))
        self.assertGreaterEqual(len(seen), 12)
        self.assertLessEqual(seen, set(BY_ID))


class HeavyTests(unittest.TestCase):
    """tools/variants.py: thousands of variants of the 15 tricks, and thousands of harmless events."""

    @classmethod
    def setUpClass(cls):
        with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]):
            import variants
        cls.results, cls.normal, cls.alarms, cls.noticed = variants.measure()

    def test_the_rules_catch_every_variant(self):
        for name, (count, missed, _) in self.results.items():
            with self.subTest(name):
                self.assertGreater(count, 30)
                self.assertEqual(missed, [])

    def test_the_scanner_notices_every_variant_in_every_log_form(self):
        self.assertGreater(sum(r[0] for r in self.results.values()), 4000)
        for name, (_, _, unseen) in self.results.items():
            with self.subTest(name):
                self.assertEqual(unseen, [])

    def test_harmless_events_stay_quiet(self):
        self.assertGreater(self.normal, 1500)
        self.assertEqual((self.alarms, self.noticed), ([], []))


if __name__ == "__main__":
    unittest.main()
