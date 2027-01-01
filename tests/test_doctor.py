"""sarab doctor: says what is broken, sends nothing, and shows no secret."""
import io
import json
import os
import shutil
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from sarab import doctor
from sarab.__main__ import main

QUIET = {name: "" for name in (*doctor.PROXIES, "SSL_CERT_FILE", "VT_API_KEY")}


def no_network(*args, **kw):
    raise AssertionError("the network was used")


class DoctorTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        patch = mock.patch.dict(os.environ, QUIET)
        patch.start()
        self.addCleanup(patch.stop)

    def file(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def run_it(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(["doctor", *args])
        return code, out.getvalue()

    def lines(self, level, *args, **kw):
        return [f"{part}: {text}" for found, part, text in doctor.look(*args, **kw) if found == level]

    def test_all_is_well_without_a_network(self):
        with mock.patch("socket.getaddrinfo", no_network), mock.patch("socket.socket", no_network):
            code, out = self.run_it()
        self.assertEqual(code, 0, out)
        self.assertNotIn("FAIL", out.replace("0 failed", ""))
        for part in ("Scanner", "Rule pack splunk", "Rules", "evtx"):
            self.assertIn(part, out)

    def test_automation_summary_is_offline_and_omits_diagnostics(self):
        settings = self.file("private-settings.toml", '[watch]\nwebhook = "https://hooks.example.org/private-token"\n')
        with mock.patch("socket.getaddrinfo", no_network), mock.patch("socket.socket", no_network):
            for strict in (False, True):
                args = ["--strict"] if strict else []
                code, out = self.run_it("--config", settings, "--format", "json", *args)
                self.assertEqual(code, int(strict))
                self.assertNotIn("private-token", out)
                self.assertNotIn("private-settings", out)
                data = json.loads(out)
                self.assertEqual(data["schema_version"], "1.0")
                self.assertEqual(data["sarab_version"], doctor.__version__)
                self.assertFalse(data["online"])
                self.assertEqual(data["strict"], strict)
                self.assertEqual(data["passed"], not strict)
                self.assertIn({"component": "State file", "status": "WARN"}, data["checks"])
                for status in ("OK", "WARN", "FAIL"):
                    self.assertEqual(data["counts"][status], sum(c["status"] == status for c in data["checks"]))
        code, out = self.run_it("--config", settings, "--strict")
        self.assertEqual(code, 1)
        self.assertNotIn("Ready.", out)

    def test_damaged_packs_do_not_stop_other_checks(self):
        folder = self.root / "packs"
        shutil.copytree(doctor.packs.FOLDER, folder)
        damaged = folder / "defender.json"
        pack = json.loads(damaged.read_text(encoding="utf-8"))
        (folder / "cortex.json").unlink()
        entries = pack["rules"]
        with mock.patch.object(doctor.packs, "FOLDER", folder):
            for contents in ("{", "null", json.dumps(dict(pack, rules=entries[:-1])),
                             json.dumps(dict(pack, rules=[entries[0]] + entries[:-1])),
                             json.dumps(dict(pack, rules=[dict(entries[0], query=" ")] + entries[1:]))):
                damaged.write_text(contents, encoding="utf-8")
                code, out = self.run_it("--format", "json")
                self.assertEqual(code, 1)
                data = json.loads(out)
                self.assertFalse(data["passed"])
                failed = [c["component"] for c in data["checks"] if c["status"] == "FAIL"]
                self.assertEqual(failed, ["Rule pack cortex", "Rule pack defender"])
                self.assertIn({"component": "Scanner", "status": "OK"}, data["checks"])

    def test_settings_and_allow_files(self):
        soon, gone = date.today() + timedelta(days=3), date.today() - timedelta(days=1)
        entry = '[[allow]]\ncheck = "override"\ntext = "abcdef"\nreason = "ok"\nexpires = {}\n'
        self.file("soon.toml", entry.format(soon))
        ended = self.file("ended.toml", entry.format(gone))
        settings = self.file("sarab.toml", '[scan]\nallow = "soon.toml"\n[watch]\nsyslog = "tls://siem.example.com:6514"\n'
                                           'webhook = "https://hooks.example.com/services/SECRETPART"\n'
                                          f"state = {json.dumps(str(Path(ended).with_name('x.state')))}\n")
        with mock.patch("socket.getaddrinfo", no_network), mock.patch("socket.socket", no_network):
            code, out = self.run_it("--config", settings)
            self.assertEqual(code, 0, out)
            self.assertIn("ends after", out)
            self.assertIn("Not contacted", out)
            self.assertNotIn("SECRETPART", out)
            code, out = self.run_it("--config", settings, "--allow", ended)
        self.assertEqual(code, 1)
        self.assertIn("1 past the expires date", out)

    def test_wrong_settings(self):
        for text, message in (('[scan]\nformat = "pdf"\n', "must be one of"), ("[scan]\nx = 1\n", "unknown option"),
                              ('[watch]\nsyslog = "10.0.0.5:514"\n', "--allow-private"),
                              ('[watch]\nsyslog = "8.8.8.8:514"\nallow-private = true\n', "without encryption"),
                              ('[watch]\nwebhook = "ftp://x"\n', "http or https"),
                              ('[watch]\nwebhook = "http://169.254.169.254/x"\nallow-private = true\n', "never sends there"),
                              ('[watch]\nstate = "missing-folder/x.state"\n', "State file"),
                              ('[scan]\nallow = "missing.toml"\n', "missing.toml")):
            with self.subTest(text):
                code, out = self.run_it("--config", self.file("sarab.toml", text))
                self.assertEqual(code, 1, out)
                self.assertIn(message, out)

    def test_a_file_that_is_no_state_file(self):
        state = self.file("x.state", json.dumps({"log": "a.log", "version": 99}))
        self.assertEqual(len(self.lines(doctor.FAIL, self.file("s.toml", f"[watch]\nstate = {json.dumps(state)}\n"))), 1)

    def test_no_state_file_is_a_warning(self):
        settings = self.file("s.toml", '[watch]\nsyslog = "tls://siem.example.com:6514"\n')
        self.assertTrue(any("State file" in t for t in self.lines(doctor.WARN, settings)))

    def test_a_damaged_installation(self):
        here = self.root / "sarab"
        shutil.copytree(doctor.HERE / "rules", here / "rules")
        rule = here / "rules" / "long_dash_in_powershell.yml"
        rule.write_text(rule.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
        with mock.patch.object(doctor, "HERE", here):
            self.assertTrue(any("not made from the rules here: long_dash" in t for t in self.lines(doctor.FAIL)))
        with mock.patch.object(doctor, "scan", lambda records: mock.Mock(findings=[])):
            self.assertTrue(any("missed" in t for t in self.lines(doctor.FAIL)))
        with mock.patch.object(doctor, "version", side_effect=doctor.PackageNotFoundError):
            self.assertEqual(len(self.lines(doctor.FAIL)), len(doctor.PACKAGES))

    def test_online_connects_and_sends_nothing(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        settings = self.file("s.toml", f'[watch]\nsyslog = "tcp://127.0.0.1:{port}"\nallow-private = true\n')
        self.assertTrue(any("answers" in t for t in self.lines(doctor.OK, settings, online=True)))
        sock, _ = server.accept()
        sock.settimeout(5)
        self.assertEqual(sock.recv(100), b"")
        sock.close()
        server.close()
        self.assertTrue(any("does not answer" in t for t in self.lines(doctor.WARN, settings, online=True)))

    def test_surroundings(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://user:SECRET@proxy:1", "VT_API_KEY": "SECRET" * 9,
                                          "SSL_CERT_FILE": str(self.root / "no.pem")}):
            code, out = self.run_it()
        self.assertEqual(code, 0)
        self.assertNotIn("SECRET", out)
        for part in ("Proxy", "Certificates", "a key is set"):
            self.assertIn(part, out)



if __name__ == "__main__":
    unittest.main()
