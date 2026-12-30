"""Where findings may be sent: private and cloud addresses, encryption, redirects, secrets and trying again.
Every server here runs on this computer. Nothing is sent to the internet."""
import io
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from sarab import net, watch
from sarab.scan import Finding

FINDING = Finding("override", "high", "line 1", "Image", "a\u202eb", False)
NO_PROXY = {"HTTP_PROXY": "", "HTTPS_PROXY": "", "http_proxy": "", "https_proxy": "", "NO_PROXY": "*", "no_proxy": "*"}


def answers(*addresses):
    """A name server that gives these addresses."""
    def getaddrinfo(host, port, type=0):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, type, 0, "", (a, port)) for a in addresses]
    return mock.patch("socket.getaddrinfo", getaddrinfo)


class AddressTests(unittest.TestCase):
    PRIVATE = ("127.0.0.1", "127.9.9.9", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1",
               "::1", "fc00::1", "fd12::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "2002:0a00:0001::1",
               "64:ff9b::10.0.0.1", "240.0.0.1")
    NEVER = ("169.254.169.254", "169.254.1.1", "fe80::1", "fe80::1%eth0", "fd00:ec2::254", "100.100.100.200",
             "168.63.129.16", "::ffff:169.254.169.254", "64:ff9b::169.254.169.254", "2002:a9fe:a9fe::1",
             "0.0.0.0", "::", "224.0.0.1", "ff02::1")
    PUBLIC = ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::8.8.8.8")

    def test_private_addresses_need_the_option(self):
        for ip in self.PRIVATE:
            with self.subTest(ip):
                with self.assertRaisesRegex(net.Refused, "--allow-private"):
                    net.check(ip)
                net.check(ip, private=True)
                net.check(ip, private=True, encrypted=False)

    def test_cloud_addresses_are_never_allowed(self):
        for ip in self.NEVER:
            for private in (False, True):
                with self.subTest(ip, private=private), self.assertRaisesRegex(net.Refused, "never"):
                    net.check(ip, private)

    def test_public_addresses_need_encryption(self):
        for ip in self.PUBLIC:
            with self.subTest(ip):
                net.check(ip)
                for private in (False, True):
                    with self.assertRaisesRegex(net.Refused, "without encryption"):
                        net.check(ip, private, encrypted=False)

    def test_one_bad_address_of_a_name_is_enough(self):
        with answers("8.8.8.8", "10.0.0.1"), self.assertRaises(net.Refused):
            net.resolve("chat.example", 443)
        with answers("8.8.8.8"):
            self.assertEqual(net.resolve("chat.example", 443), [(socket.AF_INET, ("8.8.8.8", 443))])

    def test_other_ways_to_write_an_address(self):
        """The check looks at what the computer made of the name, not at how the name was written."""
        for host in ("2130706433", "0x7f.1", "127.1", "localhost"):
            with self.subTest(host):
                try:
                    socket.getaddrinfo(host, 80)
                except OSError:
                    continue                            # this computer does not know the short form
                with self.assertRaises(net.Refused):
                    net.resolve(host, 80)

    def test_the_name_changes_after_the_start(self):
        """DNS rebinding: public when Sarab starts, private when it sends."""
        with mock.patch.dict(os.environ, NO_PROXY):
            with answers("8.8.8.8"):
                poster = net.Poster("https://chat.example/hook")
            with answers("169.254.169.254"):
                problem, _, again = poster.post(b"{}")
        self.assertIn("never sends there", problem)
        self.assertFalse(again)

    def test_bad_web_addresses(self):
        for url in ("ftp://x/", "https://", "file:///etc/passwd", "https://a:b@chat.example/", "https://x:99999/",
                    "https://chat.example/a b", "https://ch\u0430t.example/", "https://chat.example/\r\nX: y", "//x/y"):
            with self.subTest(url), self.assertRaises(ValueError):
                net.Poster(url)
        for url in ("http://127.0.0.1/", "https://10.0.0.1/", "http://169.254.169.254/latest", "http://8.8.8.8/"):
            with self.subTest(url), self.assertRaisesRegex(ValueError, "refused"):
                net.Poster(url)


class Answer(BaseHTTPRequestHandler):
    """Answers with the codes in self.server.codes, one after another, then 200."""

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.asked.append(self.path)
        code = self.server.codes.pop(0) if self.server.codes else 200
        self.send_response(code)
        for name, value in self.server.extra.items():
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST

    def log_message(self, *args):
        pass


class SendTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.dict(os.environ, NO_PROXY)
        patch.start()
        self.addCleanup(patch.stop)
        self.server = HTTPServer(("127.0.0.1", 0), Answer)
        self.server.codes, self.server.extra, self.server.asked = [], {}, []
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.now = 1000.0
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.hook = watch.Webhook(self.base + "/services/T0SECRET?token=abc", private=True, clock=lambda: self.now)

    def send(self, action):
        with redirect_stderr(io.StringIO()) as err:
            action()
        return err.getvalue()

    def test_waits_longer_each_time_and_loses_nothing(self):
        self.server.codes = [500, 503, 429]
        waits = [self.send(lambda: self.hook.send("a.log", FINDING))]
        for wait in (1, 2):
            self.now += wait - 0.1
            self.assertEqual(self.send(self.hook.flush), "")        # too early
            self.now += 0.1
            waits.append(self.send(self.hook.flush))
        for text, seconds in zip(waits, (1, 2, 4), strict=True):
            self.assertIn(f"trying again in {seconds} seconds", text)
        self.now += 4
        self.assertEqual(self.send(self.hook.flush), "")
        self.assertEqual((len(self.server.asked), len(self.hook.line), self.hook.failures), (4, 0, 0))

    def test_waits_as_long_as_the_server_asks_but_not_for_ever(self):
        for asked, seconds in (("30", 30), ("99999", 300), ("soon", 1), ("-5", 1)):
            self.server.codes, self.server.extra = [429], {"Retry-After": asked}
            hook = watch.Webhook(self.base, private=True, clock=lambda: self.now)
            self.assertIn(f"in {seconds} seconds", self.send(lambda hook=hook: hook.send("a", FINDING)), asked)

    def test_no_second_try_when_it_cannot_help(self):
        self.server.codes = [404]
        self.assertIn("this finding was not sent", self.send(lambda: self.hook.send("a", FINDING)))
        self.assertEqual(len(self.hook.line), 0)
        self.assertIn("1 findings did not reach the webhook", self.send(self.hook.close))

    def test_redirects_are_not_followed(self):
        for code in (301, 302, 303, 307, 308):
            self.server.codes, self.server.asked = [code], []
            self.server.extra = {"Location": self.base + "/other"}
            self.assertIn("points to another address", self.send(lambda: self.hook.send("a", FINDING)))
            self.assertEqual(len(self.server.asked), 1)

    def test_the_secret_address_is_never_printed(self):
        self.server.codes = [500, 404]
        said = self.send(lambda: self.hook.send("a", FINDING))
        self.now += 10
        said += self.send(self.hook.flush)
        for problem in (OSError("x /services/T0SECRET?token=abc"), ValueError(self.hook.poster.url)):
            with mock.patch.object(self.hook.poster, "_open", side_effect=problem):
                self.now += 1000
                said += self.send(lambda: self.hook.send("a", FINDING))
        self.assertIn("[hidden]", said)
        for secret in ("T0SECRET", "abc"):
            self.assertNotIn(secret, said)

    def test_a_full_line_drops_the_oldest(self):
        sender = watch.Sender(clock=lambda: self.now)
        sender.deliver = lambda message: ("down", None, True)
        sender.WAITING = 3
        self.send(lambda: [sender.add(n) for n in range(5)])
        self.assertEqual((list(sender.line), sender.lost), ([2, 3, 4], 2))
        self.assertIn("5 findings did not reach", self.send(sender.close))


class SyslogTests(unittest.TestCase):
    def test_bad_addresses(self):
        for address in ("x", "x:0", "x:70000", "x:\u0665", ":514", "tls://x", "udp://x:514", "http://x/y:1"):
            with self.subTest(address), self.assertRaises(ValueError):
                watch.Syslog(address)
        with self.assertRaisesRegex(ValueError, "--allow-private"):
            watch.Syslog("10.0.0.5:514")
        with self.assertRaisesRegex(ValueError, "without encryption"):
            watch.Syslog("8.8.8.8:514", private=True)

    def test_long_message_is_cut_between_characters(self):
        syslog = watch.Syslog("127.0.0.1:514", private=True)
        syslog.deliver = lambda message: ("down", None, True)
        with redirect_stderr(io.StringIO()):
            syslog.send("\u0645" * 60000, "high")
        self.assertLessEqual(len(syslog.line[0]), 65000)
        self.assertTrue(syslog.line[0].decode().endswith("\u0645"))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
class EncryptedTests(unittest.TestCase):
    """A real TLS server with a certificate made for this test."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.files = {}
        for name in ("localhost", "other.example"):
            cert, key = Path(cls.folder.name, name + ".pem"), Path(cls.folder.name, name + ".key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key),
                            "-out", str(cert), "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"],
                           check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
            cls.files[name] = str(cert), str(key)

    def serve(self, name, version=None):
        """Starts a server that keeps what it receives. Returns its port and the list."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*self.files[name])
        listener, received = socket.create_server(("127.0.0.1", 0)), []
        listener.settimeout(10)

        def run():
            try:
                sock, _ = listener.accept()
                sock.settimeout(10)
                with context.wrap_socket(sock, server_side=True) as s:
                    while data := s.recv(65536):
                        received.append(data)
            except OSError:
                pass                                    # the other side refused the certificate
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(listener.close)
        return listener.getsockname()[1], received, thread

    def test_syslog_over_tls(self):
        port, received, thread = self.serve("localhost")
        with answers("127.0.0.1"), mock.patch.dict(os.environ, {"SSL_CERT_FILE": self.files["localhost"][0]}):
            syslog = watch.Syslog(f"tls://localhost:{port}", private=True)
            syslog.send("CEF:0|one \u0645", "high")
            syslog.send("CEF:0|two", "low")
            syslog.close()
        thread.join(10)
        data = b"".join(received)
        for text in ("CEF:0|one \u0645", "CEF:0|two"):
            size, data = data.split(b" ", 1)            # RFC 5425: the length, a space, the message
            self.assertTrue(data[:int(size)].decode().endswith(text))
            data = data[int(size):]
        self.assertEqual(data, b"")

    def test_old_versions_of_tls_are_refused(self):
        context = net._context()
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_wrong_certificates_are_refused(self):
        for name, trusted in (("localhost", None), ("other.example", "other.example")):
            port, received, _ = self.serve(name)
            env = {"SSL_CERT_FILE": self.files[trusted][0]} if trusted else {}
            with self.subTest(name), answers("127.0.0.1"), mock.patch.dict(os.environ, env), \
                    redirect_stderr(io.StringIO()) as err:
                watch.Syslog(f"tls://localhost:{port}", private=True).send("secret", "high")
                self.assertIn("certificate verify failed", err.getvalue())
                self.assertIn("was not sent", err.getvalue())
            self.assertEqual(received, [])

    def test_webhook_checks_the_certificate_too(self):
        port, received, _ = self.serve("localhost")
        with answers("127.0.0.1"), mock.patch.dict(os.environ, NO_PROXY):
            problem, _, again = net.Poster(f"https://localhost:{port}/hook", private=True).post(b"{}")
        self.assertIn("certificate verify failed", problem)
        self.assertFalse(again)
        self.assertEqual(received, [])


if __name__ == "__main__":
    unittest.main()
