"""File hashes in findings, and the VirusTotal lookup. A small server on this computer plays VirusTotal: no test
goes to the internet."""
import contextlib
import csv
import http.client
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from sarab import output, virustotal
from sarab.__main__ import main
from sarab.scan import describe, scan
from sarab.view import EICAR, example, result
from sarab.watch import cef
from sarab.web import make_server

A, B = "ab" * 32, "cd" * 32
BAD = r"C:\Temp\svch0st.exe"
KEY = "test-key-for-the-pretend-server"


def files(**fields):
    fields = {k.replace("__", "."): v for k, v in fields.items()}
    return scan([("line 1", fields)]).findings[0].files


class OwnerTests(unittest.TestCase):
    def test_sysmon_process(self):
        f, = files(Event__EventData__Image=BAD, Event__EventData__ParentImage=r"C:\Windows\explorer.exe",
                   Event__EventData__Hashes=f"SHA1={'1a' * 20},MD5={'2b' * 16},SHA256={A.upper()},IMPHASH={'3c' * 16}")
        self.assertEqual(f, {"file": BAD, "flagged": True, "sha256": A, "sha1": "1a" * 20, "md5": "2b" * 16})

    def test_hash_of_the_starting_program_is_not_given_to_the_disguised_one(self):
        """cmd.exe is a clean file. Showing its hash as the disguised file's would clear a bad file."""
        f, = files(Image=r"C:\Windows\System32\cmd.exe", CommandLine="cmd /c " + BAD, Hashes="SHA256=" + A)
        self.assertEqual((f["file"], f["flagged"]), (r"C:\Windows\System32\cmd.exe", False))

    def test_library_and_created_file_belong_to_that_file(self):
        for name in ("ImageLoaded", "TargetFilename"):
            f, = files(**{"Image": r"C:\Windows\explorer.exe", name: BAD, "Hashes": "SHA256=" + A})
            self.assertEqual((f["file"], f["flagged"]), (BAD, True))

    def test_other_products(self):
        rows = [dict(process__executable=BAD, process__hash__sha256=A, process__parent__executable="/bin/sh",
                     process__parent__hash__sha256=B),
                dict(FolderPath=BAD, SHA256=A, InitiatingProcessFolderPath="/bin/sh", InitiatingProcessSHA256=B),
                dict(action_process_image_path=BAD, action_process_image_sha256=A,
                     actor_process_image_path="/bin/sh", actor_process_image_sha256=B)]
        for row in rows:
            self.assertEqual([(f["file"], f["flagged"], f["sha256"]) for f in files(**row)],
                             [(BAD, True, A), ("/bin/sh", False, B)])

    def test_events_kept_as_one_text_or_as_json(self):
        text = f"Process Create:\r\nImage: {BAD}\r\nHashes: MD5={'2b' * 16},SHA256={A}\r\nParentImage: C:\\x.exe\r\n"
        for row in ({"Message": text}, {"EventData": json.dumps({"Image": BAD, "Hashes": f"SHA256={A}"})},
                    {"Message": text, "Image": BAD, "Hashes": f"SHA256={A}"}):
            f, = files(**row)
            self.assertEqual((f["file"], f["flagged"], f["sha256"]), (BAD, True, A))

    def test_text_line_does_not_say_whose_hash_it_is(self):
        f, = files(line=f"started {BAD} SHA256={A}")
        self.assertEqual((f["file"], f["flagged"], f["sha256"]), ("", False, A))

    def test_things_that_only_look_like_file_hashes(self):
        for row in ({"TargetFilename": BAD + "\\" + A}, {"Details": A}, {"tls.server.hash.sha256": A},
                    {"Hashes": "SHA256=" + "0" * 64}, {"Hashes": "SHA256=abc"}, {"sha256": "not a hash"},
                    {"Hashes": "SHA256=" + A, "ClientInfo": "user: x"}, {"file.code_signature.thumbprint_sha256": A}):
            self.assertEqual(files(**{"CommandLine": BAD, **row}), [], row)

    def test_hostile_text_does_not_stop_the_scan(self):
        for value in ("{" * 5000 + "Hashes", '{"Hashes": 5}', "[1]\nHashes: SHA256=", '{"Hashes": null, "x": [1]}'):
            self.assertEqual(files(CommandLine=BAD, Message=value), [])


class HostileTests(unittest.TestCase):
    def test_a_long_line_of_spaces_is_quick(self):
        start = time.process_time()
        files(m="Hashes\na: " + " " * 99_000 + "x", Image=BAD)
        files(m="Hashes" + "\n" * 99_000 + "x", Image=BAD)
        self.assertLess(time.process_time() - start, 3)          # took over a minute before

    def test_strange_answers_become_a_message(self):
        for problem in (http.client.IncompleteRead(b"x"), http.client.BadStatusLine("x"), None):
            answer = mock.MagicMock()
            read = answer.__enter__.return_value.read
            read.side_effect, read.return_value = problem, b"[" * 200_000
            with mock.patch.object(virustotal, "_open", return_value=answer), \
                    self.assertRaises(virustotal.VirusTotalError) as caught:
                virustotal.lookup(A, KEY)
            self.assertNotIn(KEY, str(caught.exception))

    def test_nothing_is_sent_unless_asked(self):
        """Any connection fails this test, with a key set and a hash in the log."""
        refuse = mock.Mock(side_effect=AssertionError("Sarab tried to use the network"))
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {virustotal.KEY: KEY}), \
                mock.patch("socket.socket.connect", refuse), mock.patch("socket.getaddrinfo", refuse), \
                contextlib.redirect_stdout(io.StringIO()):
            log = Path(folder, "log.jsonl")
            log.write_text(json.dumps({"Image": BAD, "Hashes": "SHA256=" + A}) + "\n", encoding="utf-8")
            for form in ("text", "json", "csv", "sarif", "html", "cef"):
                self.assertEqual(main(["scan", str(log), "--format", form]), 0)
            self.assertEqual(main(["code", str(log)]), 0)
        refuse.assert_not_called()


class EventTests(unittest.TestCase):
    def test_who_where_and_when(self):
        sysmon = {"Event.System.Computer": "PC1", "Event.System.TimeCreated.#attributes.SystemTime": "2026-12-29T08:00Z",
                  "Event.EventData.User": "LAB\\huda", "Event.EventData.Image": BAD, "Event.EventData.ParentImage": "p.exe"}
        elastic = {"host.name": "PC1", "@timestamp": "2026-12-29T08:00Z", "user.name": "LAB\\huda",
                   "process.executable": BAD, "process.parent.executable": "p.exe"}
        want = {"time": "2026-12-29T08:00Z", "computer": "PC1", "user": "LAB\\huda", "program": BAD, "parent": "p.exe"}
        for fields in (sysmon, elastic):
            self.assertEqual(scan([("1", fields)]).findings[0].event, want)

    def test_missing_long_and_hidden_values(self):
        event = scan([("1", {"CommandLine": BAD + " " + "a" * 900, "User": "-", "Computer": "P\u200bC"})]).findings[0].event
        self.assertEqual((len(event["command"]), event["computer"], "user" in event), (501, "P[U+200B]C", False))


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.report = scan([("line 1", {"Image": "C:\\invoice\u202efdp.exe", "Hashes": "SHA256=" + A})])

    def test_every_output_shows_the_hash_and_no_hidden_characters(self):
        results = [("a.log", self.report)]
        for made in (describe(self.report.findings[0]), output.json_lines(results), output.csv_text(results),
                     output.sarif(results), output.html_report(results), cef("a.log", self.report.findings[0])):
            self.assertIn(A, made)
            self.assertNotIn("\u202e", made)
        self.assertNotIn("\u202e", json.dumps(result([("1", {"Image": "a\u202efdp.exe", "Hashes": "SHA256=" + A})])
                                               ["findings"][0]["files"], ensure_ascii=False))

    def test_spreadsheet_names_the_owner(self):
        row = list(csv.DictReader(io.StringIO(output.csv_text([("a", self.report)]))))[0]
        self.assertEqual((row["file hash"], row["hash belongs to"]), (A, "C:\\invoice[U+202E]fdp.exe"))

    def test_cef_hash_is_only_the_disguised_file(self):
        other = scan([("1", {"Image": r"C:\cmd.exe", "CommandLine": BAD, "Hashes": "SHA256=" + A})]).findings[0]
        self.assertNotIn("fileHash", cef("a", other))

    def test_example_has_a_harmless_hash(self):
        found = result(example())["findings"]
        self.assertEqual({f["hash"] for x in found for f in x["files"]}, {EICAR})


class Pretend(BaseHTTPRequestHandler):
    """VirusTotal, as its API pages describe it."""

    def do_GET(self):
        s = self.server
        s.asked.append((self.path, self.headers.get("x-apikey")))
        value = self.path.rsplit("/", 1)[1]
        status, body = 200, {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 60, "suspicious": 1, "harmless": 0, "undetected": 9, "timeout": 2,
                                    "failure": 0, "type-unsupported": 4, "confirmed-timeout": 0},
            "meaningful_name": "mimi\u202ekatz.exe", "last_analysis_date": 1767000000,
            "popular_threat_classification": {"suggested_threat_label": "trojan.mimikatz"},
            "first_submission_date": 1700000000, "times_submitted": 41, "type_description": "Win32 EXE",
            "size": 1355264, "names": ["mimi\u202ekatz.exe", "m.exe"], "tags": ["peexe", "64bits"],
            "last_analysis_results": {
                "Zoner": {"category": "malicious", "engine_name": "Zoner", "result": "Trojan.X"},
                "Microsoft": {"category": "malicious", "engine_name": "Microsoft", "result": "HackTool:Win32/Mimikatz"},
                "Odd": {"category": "suspicious", "engine_name": "Odd", "result": None},
                "Quiet": {"category": "undetected", "engine_name": "Quiet", "result": None}},
            "sandbox_verdicts": {"Box": {"category": "malicious", "sandbox_name": "Box", "malware_names": ["Mimikatz"]}},
            "signature_info": {"verified": "Signed", "signers": "Some Company; Some Root"}}}}
        if s.limited:
            s.limited -= 1
            status, body = 429, {"error": {"code": "QuotaExceededError"}}
        elif s.busy:
            s.busy -= 1
            status, body = 503, {"error": {"code": "TransientError"}}
        elif self.headers.get("x-apikey") != KEY:
            status, body = 401, {"error": {"code": "WrongCredentialsError"}}
        elif value == B:
            status, body = 404, {"error": {"code": "NotFoundError"}}
        elif value == "ee" * 32:
            status = 302
        elif value == "ff" * 32:
            body = {"data": []}
        self.send_response(status)
        if status == 302:
            self.send_header("Location", f"http://127.0.0.1:{s.server_port}/stolen/{A}")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *args):
        pass


class VirusTotalTests(unittest.TestCase):
    def setUp(self):
        self.vt = ThreadingHTTPServer(("127.0.0.1", 0), Pretend)
        self.vt.asked, self.vt.limited, self.vt.busy = [], 0, 0
        threading.Thread(target=self.vt.serve_forever, daemon=True).start()
        self.addCleanup(self.vt.server_close)
        self.addCleanup(self.vt.shutdown)
        for p in (mock.patch.object(virustotal, "API", f"http://127.0.0.1:{self.vt.server_port}/api/v3/files/"),
                  mock.patch.object(virustotal, "WAIT", 0), mock.patch.object(virustotal, "PAUSES", (0, 0)), mock.patch.dict(os.environ, {"VT_API_KEY": KEY})):
            p.start()
            self.addCleanup(p.stop)

    def test_real_address_is_https(self):
        mock.patch.stopall()
        self.assertTrue(virustotal.API.startswith(("https://www.virustotal.com/", "http://127.0.0.1")))
        self.assertIn('API = "https://www.virustotal.com/api/v3/files/"',
                      Path(virustotal.__file__).read_text(encoding="utf-8"))

    def test_answers(self):
        a = virustotal.lookup(A, KEY)
        self.assertEqual((a["malicious"], a["engines"], a["threat"], a["signed"], a["checked"]),
                         (60, 70, "trojan.mimikatz", "Some Company", "2025-12-29"))
        self.assertEqual((a["first_seen"], a["times"], a["type"], a["size"]), ("2023-11-14", 41, "Win32 EXE", 1355264))
        self.assertEqual(a["found_by"], [("Microsoft", "HackTool:Win32/Mimikatz"), ("Odd", "suspicious"),
                                         ("Zoner", "Trojan.X")])
        self.assertEqual((a["sandboxes"], a["names"][0]), ([("Box", "malicious", "Mimikatz")], "mimi[U+202E]katz.exe"))
        self.assertEqual(a["name"], "mimi[U+202E]katz.exe")
        self.assertFalse(virustotal.lookup(B, KEY)["known"])
        self.assertIn("does not mean it is safe", virustotal.describe({"known": False}))

    def test_only_a_hash_is_ever_sent(self):
        for bad in ("../users/x", A + "/comments", A.upper(), "", BAD):
            self.assertRaises(virustotal.VirusTotalError, virustotal.lookup, bad, KEY)
        for bad in ("", "short", "key\r\nX-Other: 1" + "a" * 30):
            self.assertRaises(virustotal.BadKey, virustotal.lookup, A, bad)
        self.assertEqual(self.vt.asked, [])

    def test_key_does_not_follow_a_redirect(self):
        self.assertRaises(virustotal.VirusTotalError, virustotal.lookup, "ee" * 32, KEY)
        self.assertEqual(len(self.vt.asked), 1)

    def test_problems_never_show_the_key(self):
        wrong = "wrong-" + "k" * 30
        for value, key in ((A, wrong), ("ff" * 32, KEY)):
            with self.assertRaises(virustotal.VirusTotalError) as e:
                virustotal.lookup(value, key)
            self.assertNotIn(key, str(e.exception))
        with mock.patch.object(virustotal, "API", "http://127.0.0.1:1/"):
            self.assertRaises(virustotal.VirusTotalError, virustotal.lookup, A, KEY)

    def test_waits_once_when_the_limit_is_reached(self):
        self.vt.limited = 1
        self.assertEqual(set(virustotal.lookup_all([A, B, A], KEY)), {A, B})
        self.vt.limited = 2
        with self.assertRaises(virustotal.LimitReached) as e:
            virustotal.lookup_all([A], KEY)
        self.assertEqual(e.exception.done, {})

    def test_tries_again_when_virustotal_is_busy(self):
        said, slept = [], []
        self.vt.busy = 2
        with mock.patch.object(virustotal, "PAUSES", (2, 5)):
            self.assertTrue(virustotal.lookup_all([A], KEY, said.append, slept.append)[A]["known"])
            self.assertEqual(slept, [2, 5])
            self.assertIn("Trying again in 5 seconds", said[1])
            self.vt.busy = 9
            with self.assertRaises(virustotal.Busy) as e:
                virustotal.lookup_all([B, A], KEY, said.append, slept.append)
        self.assertEqual((e.exception.done, len(self.vt.asked)), ({}, 6))           # not for ever

    def test_what_is_wrong_is_said_without_the_key(self):
        for problem, text, kind in (
                (urllib.error.URLError(socket.gaierror(KEY)), "may be offline", virustotal.VirusTotalError),
                (ConnectionResetError(KEY), "may be offline", virustotal.VirusTotalError),
                (urllib.error.URLError(ssl.SSLCertVerificationError(KEY)), "certificate", virustotal.VirusTotalError),
                (TimeoutError(KEY), "in time", virustotal.Busy),
                (urllib.error.URLError(TimeoutError(KEY)), "in time", virustotal.Busy),
                (ValueError(KEY), "could not be read", virustotal.VirusTotalError)):
            with self.subTest(repr(problem)), mock.patch.object(virustotal, "_open", side_effect=problem), \
                    self.assertRaises(virustotal.VirusTotalError) as e:
                virustotal.lookup(A, KEY)
            self.assertIs(type(e.exception), kind)
            self.assertIn(text, str(e.exception))
            self.assertNotIn(KEY, "".join(traceback.format_exception(e.exception)))

    def test_offline_scan_still_gives_the_findings(self):
        with mock.patch.object(virustotal, "_open", side_effect=urllib.error.URLError(socket.gaierror())):
            code, out, err = self.run_scan("--virustotal")
        self.assertEqual(code, 2)
        self.assertIn(A, out)
        self.assertIn("may be offline", err)

    def test_open_program_remembers_and_waits(self):
        now = [100.0]
        lookups = virustotal.Lookups(clock=lambda: now[0])
        self.assertEqual(lookups.ask(A, KEY), lookups.ask(A, KEY))
        self.assertEqual(len(self.vt.asked), 1)
        self.assertRaises(virustotal.BadKey, lookups.ask, A, "wrong-" + "k" * 30)   # a wrong key gets no kept answer
        now[0] += virustotal.KEEP
        lookups.ask(A, KEY)
        self.assertEqual(len(self.vt.asked), 3)
        with mock.patch.object(virustotal, "WAIT", 60):
            self.vt.limited = 1
            self.assertRaises(virustotal.LimitReached, lookups.ask, B, KEY)
            now[0] += 20
            with self.assertRaisesRegex(virustotal.LimitReached, "in 40 seconds"):
                lookups.ask(B, KEY)
            self.assertEqual(len(self.vt.asked), 4)                                 # it did not ask again
            self.assertTrue(lookups.ask(A, KEY)["known"])                           # what it knows still works
            now[0] += 40
            self.assertFalse(lookups.ask(B, KEY)["known"])
        with mock.patch.object(virustotal, "MOST", 1):
            lookups.ask("cc" * 32, KEY)
            self.assertEqual(len(lookups.answers), 1)

    def test_no_settings_file_can_turn_it_on(self):
        """A shared settings file must not make everyone in a team send hashes, and must not hold the key."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "sarab.toml")
            for line in ("virustotal = true", f'virustotal-key = "{KEY}"', f'VT_API_KEY = "{KEY}"'):
                path.write_text("[scan]\n" + line, encoding="utf-8")
                code, _, err = self.run_scan("--config", str(path))
                self.assertEqual(code, 2, line)
                self.assertNotIn(KEY, err)
        self.assertEqual(self.vt.asked, [])

    def run_scan(self, *options):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder, "a.jsonl")
            rows = [{"Image": BAD, "CommandLine": BAD, "Hashes": "SHA256=" + A},
                    {"Image": r"C:\Windows\cmd.exe", "CommandLine": "cmd /c " + BAD, "Hashes": "SHA256=" + B}]
            log.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["scan", str(log), *options])
        return code, out.getvalue(), err.getvalue()

    def test_command_asks_only_when_told_and_only_about_the_disguised_file(self):
        self.assertEqual(self.run_scan()[0], 0)
        self.assertEqual(self.vt.asked, [])
        code, out, said = self.run_scan("--virustotal")
        self.assertEqual((code, self.vt.asked), (0, [("/api/v3/files/" + A, KEY)]))
        self.assertIn("60 of 70 antivirus engines call it malicious", out)
        self.assertIn("about 1 file. Only the hash of each file leaves this computer", said)
        self.assertNotIn("\u202e", out)
        for form in ("json", "csv", "html", "sarif"):
            self.assertIn("trojan.mimikatz", self.run_scan("--virustotal", "--format", form)[1])

    def test_command_without_a_key_or_an_answer(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": ""}):
            code, out, err = self.run_scan("--virustotal")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("free one", err)
        self.vt.limited = 2
        code, out, err = self.run_scan("--virustotal")
        self.assertEqual(code, 2)                       # the findings are still shown
        self.assertIn(A, out)
        self.assertIn("0 of 1 files", err)

    def page(self, method, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.web.server_port, timeout=10)
        c.request(method, "/api/virustotal", body and json.dumps(body), {"X-Sarab": "1", **headers})
        r = c.getresponse()
        answer = r.read().decode()
        c.close()
        return r.status, json.loads(answer), answer

    def test_page(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": ""}):
            self.web = make_server()
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.addCleanup(self.web.server_close)
        self.addCleanup(self.web.shutdown)
        self.assertEqual(self.page("GET")[1], {"key": False})
        self.assertEqual(self.page("POST", {"hash": A})[1]["code"], "key")
        self.assertEqual(self.page("POST", {"hash": A, "key": "wrong-" + "k" * 30})[1]["code"], "key")
        self.assertEqual(self.page("GET")[1], {"key": False})
        status, answer, _ = self.page("POST", {"hash": A, "key": KEY})
        self.assertEqual((status, answer["malicious"]), (200, 60))
        status, answer, text = self.page("GET")         # kept until Sarab stops, but never given back
        self.assertEqual(answer, {"key": True})
        self.assertNotIn(KEY, text)
        self.assertEqual(self.page("POST", {"hash": B})[1], {"known": False})
        self.vt.limited = 1
        self.assertEqual(self.page("POST", {"hash": "cc" * 32})[1]["code"], "limit")
        self.assertEqual(self.page("POST", {"hash": A})[1]["malicious"], 60)                # asked before, so it is kept
        for bad in ([], {"key": KEY}, {"hash": A, "x": "y" * 5000}):
            self.assertEqual(self.page("POST", bad or "x")[0], 400)
        before = len(self.vt.asked)
        self.assertEqual(self.page("POST", {"hash": A}, **{"X-Sarab": "0"})[0], 403)        # another website
        self.assertEqual(self.page("POST", {"hash": A}, Host="evil.test")[0], 403)
        self.assertEqual(len(self.vt.asked), before)


if __name__ == "__main__":
    unittest.main()
