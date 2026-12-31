"""
Tries `sarab watch` from end to end against servers on this computer: syslog over UDP, TCP and TLS, and a webhook that
behaves like Slack and one that behaves like Teams. Sarab runs as its own program, as it does for people.

    python tools/check_sinks.py

Each line says PASS or FAIL. Nothing leaves this computer. The TLS check needs openssl, to make a certificate for it.
For your real SIEM or chat, see docs/sinks.md.
"""
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVENTS = ROOT / "integrations" / "validation" / "events.jsonl"
MARK = "Hunter2-MARK"                   # stands where a password would be, and must never arrive in a chat
NO_PROXY = {"NO_PROXY": "*", "no_proxy": "*"}


def watch(log, *options, seconds=3, env=None):
    """Runs sarab watch on the whole log and stops. Returns (exit code, what it said about itself)."""
    done = subprocess.run([sys.executable, "-m", "sarab", "watch", str(log), "--from-start", "--interval", "0.1",
                           "--stop-after", str(seconds), *options], capture_output=True, text=True, cwd=ROOT,
                          encoding="utf-8", timeout=60, env={**os.environ, **NO_PROXY, **(env or {})})
    return done.returncode, done.stderr


def serial(text):
    """The test events that a text is about."""
    return set(re.findall(r"SARAB-TEST-(\d\d)", text))


WANTED = {f"{n:02}" for n in range(1, 15)}


class Lines:
    """A syslog server for TCP or TLS that counts bytes, as RFC 6587 and RFC 5425 want."""

    def __init__(self, certificate=None):
        self.listener, self.data = socket.create_server(("127.0.0.1", 0)), b""
        self.port = self.listener.getsockname()[1]
        self.context = None
        if certificate:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(*certificate)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                sock, _ = self.listener.accept()
                if self.context:
                    sock = self.context.wrap_socket(sock, server_side=True)
                while part := sock.recv(65536):
                    self.data += part
                sock.close()
            except ssl.SSLError:
                continue                                # Sarab did not trust the certificate
            except OSError:
                if self.listener.fileno() < 0:
                    return

    def messages(self):
        self.listener.close()
        found, data = [], self.data
        while data:
            size, data = data.split(b" ", 1)
            found.append(data[:int(size)].decode())
            data = data[int(size):]
        return found


class Chat(ThreadingHTTPServer):
    """A webhook. codes: what it answers first, before it says 200. teams: refuses everything but a card."""

    def __init__(self, codes=(), teams=False):
        self.codes, self.teams, self.got, self.raw, self.refused = list(codes), teams, [], b"", 0
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.address = f"http://127.0.0.1:{self.server_port}/services/{MARK}?sig={MARK}"
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            self.server.raw += raw
            code = self.server.codes.pop(0) if self.server.codes else 200
            text = chat_text(json.loads(raw), self.server.teams)
            if code == 200 and text is None:
                code, self.server.refused = 400, self.server.refused + 1
            if code == 200:
                self.server.got.append(text)
            self.send_response(code)
            if code == 429:
                self.send_header("Retry-After", "1")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass


def chat_text(body, teams):
    """The text people would see, or None if the message is not exactly what the chat needs to show it as plain text."""
    try:
        if not teams:
            plain = {"mrkdwn": False, "unfurl_links": False, "unfurl_media": False}
            return body["text"] if body == {"text": body["text"], **plain} else None
        card = body["attachments"][0]
        content = card["content"]
        blocks = content["body"]
        if (body["type"] != "message" or card["contentType"] != "application/vnd.microsoft.card.adaptive"
                or (content["type"], content["version"]) != ("AdaptiveCard", "1.2")
                or {b["type"] for b in blocks} != {"RichTextBlock"}
                or {run["type"] for b in blocks for run in b["inlines"]} != {"TextRun"}):
            return None
        return "".join(run["text"] for block in blocks for run in block["inlines"])
    except (KeyError, IndexError, TypeError):
        return None


# --- the checks: each gives (True or False, what happened)

def udp(folder):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    server.bind(("127.0.0.1", 0))
    server.settimeout(1)
    code, _ = watch(EVENTS, "--syslog", f"127.0.0.1:{server.getsockname()[1]}", "--allow-private", "--heartbeat", "1")
    got = []
    try:
        while True:
            got.append(server.recv(70000).decode())
    except TimeoutError:
        server.close()
    beats = [m for m in got if "|heartbeat|" in m]
    return (code == 0 and serial("".join(got)) == WANTED and len(beats) >= 1,
            f"{len(got) - len(beats)} findings and {len(beats)} heartbeats arrived")


def tcp(folder):
    server = Lines()
    code, _ = watch(EVENTS, "--syslog", f"tcp://127.0.0.1:{server.port}", "--allow-private")
    got = server.messages()
    return code == 0 and serial("".join(got)) == WANTED, f"{len(got)} findings arrived"


def tls(folder):
    good = certificate(folder)
    server, stranger = Lines(good), Lines(good)
    with ThreadPoolExecutor(2) as pool:
        # 8 seconds: Windows needs about 2 to see that nothing listens on the IPv6 address of localhost
        trusted = pool.submit(watch, EVENTS, "--syslog", f"tls://localhost:{server.port}", "--allow-private",
                              seconds=8, env={"SSL_CERT_FILE": good[0]})
        refused = pool.submit(watch, EVENTS, "--syslog", f"tls://localhost:{stranger.port}", "--allow-private",
                              seconds=8)
    got, nothing = server.messages(), stranger.messages()
    return (trusted.result()[0] == 0 and serial("".join(got)) == WANTED and not nothing
            and "certificate verify failed" in refused.result()[1],
            f"{len(got)} findings arrived; with an unknown certificate {len(nothing)}")


def slack(folder):
    server = Chat(codes=[500, 429])
    code, said = watch(EVENTS, "--webhook", server.address, "--allow-private", seconds=6)
    return (code == 0 and serial(" ".join(server.got)) == WANTED and MARK not in said
            and said.count("trying again") == 2, f"{len(server.got)} messages, after the errors 500 and 429")


def teams(folder):
    server = Chat(teams=True)
    code, _ = watch(EVENTS, "--webhook", server.address, "--webhook-format", "teams", "--allow-private")
    return (code == 0 and serial(" ".join(server.got)) == WANTED and not server.refused,
            f"{len(server.got)} cards, {server.refused} refused")


def secrets(folder):
    """Passwords, a mention of everybody, a link, and very long texts."""
    log, server = Path(folder, "secrets.jsonl"), Chat()
    command = f"nc\u200cat --password={MARK} <!channel> https://user:{MARK}@evil.example/x"
    # Around the trick, only a part of the text is shown. Its first word is then half a password without its name.
    half = [{"CommandLine": f"app --password={MARK * 9}{'x' * n} a b c nc\u200cat"} for n in range(15)]
    events = {"CommandLine": command}, {"A" * 20000: "nc\u200cat " + "A" * 20000}, *half
    log.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    lines = Lines()
    with ThreadPoolExecutor(2) as pool:
        chat = pool.submit(watch, log, "--webhook", server.address, "--allow-private")
        siem = pool.submit(watch, log, "--syslog", f"tcp://127.0.0.1:{lines.port}", "--allow-private")
        chat.result(), siem.result()
    text, sent = " ".join(server.got), lines.messages()
    good = (server.got and "MARK" not in text and "<!channel>" not in text and "://" not in text
            and sent and all(len(m) < 6000 and "externalId=SF-" in m for m in sent))
    return bool(good), f"longest chat message {max(map(len, server.got), default=0)} characters, " \
                       f"longest syslog message {max(map(len, sent), default=0)}"


WORD = "HUNTER2MARK"                    # the same, for keys that have only capital letters and digits
KINDS = (                               # joined from parts, so that no scanner takes them for real keys
    f"--password={MARK}", f"/password {MARK}", f"api_key: '{MARK}'", f"Authorization: Basic {MARK}",
    f"Bearer {MARK}", f"curl -u huda:{MARK}", f"net user huda {MARK} /add", f"https://huda:{MARK}@files.example/",
    "AKI" + f"A{WORD}00000", "gh" + f"p_{WORD}{WORD}", "xox" + f"b-{WORD}", "ey" + f"J{WORD}.{WORD}.{WORD}",
    "-----BEGIN PRIVATE" + f" KEY----- {WORD}")


def every_secret(folder):
    """Each way to write a secret that Sarab knows, through both formats. Looks at the bytes that were sent."""
    log, chats = Path(folder, "kinds.jsonl"), (Chat(), Chat(teams=True))
    log.write_text("".join(json.dumps({"CommandLine": f"nc\u200cat KIND-{n:02} {secret}"}) + "\n"
                           for n, secret in enumerate(KINDS)), encoding="utf-8")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda c: watch(log, "--webhook", c.address, "--allow-private", "--webhook-format",
                                      "teams" if c.teams else "text"), chats))
    arrived = [{t for text in c.got for t in re.findall(r"KIND-\d\d", text) if "[hidden]" in text} for c in chats]
    leaked = sum(c.raw.count(b"MARK") for c in chats)
    return (all(len(a) == len(KINDS) for a in arrived) and not leaked and not any(c.refused for c in chats),
            f"{len(KINDS)} kinds: {len(arrived[0])} hidden in Slack, {len(arrived[1])} in Teams, {leaked} leaked")


def private(folder):
    server = Chat()
    tried = [watch(EVENTS, *options)[0] for options in (
        ("--webhook", server.address), ("--syslog", "127.0.0.1:514"), ("--syslog", "tcp://10.0.0.5:601"),
        ("--webhook", "http://169.254.169.254/latest", "--allow-private"),
        ("--syslog", "8.8.8.8:514", "--allow-private"))]
    return tried == [2] * 5 and not server.got, f"{tried.count(2)} of 5 forbidden addresses refused at the start"


def restart(folder):
    """The server is down. Sarab stops, starts again with the same state file, and delivers everything."""
    state, port = Path(folder, "a.state"), 0
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    options = ("--syslog", f"tcp://127.0.0.1:{port}", "--allow-private", "--state", str(state))
    _, said = watch(EVENTS, *options, seconds=2)
    listener = Lines.__new__(Lines)
    listener.listener, listener.data, listener.context = socket.create_server(("127.0.0.1", port)), b"", None
    threading.Thread(target=listener._run, daemon=True).start()
    watch(EVENTS, *options, seconds=2)
    got = listener.messages()
    ids = [re.search(r"externalId=(\S+)", m)[1] for m in got]
    return ("They are sent when you start Sarab again" in said and serial("".join(got)) == WANTED
            and len(ids) == len(set(ids)), f"{len(got)} findings arrived after the restart, none twice")


def certificate(folder):
    cert, key = (str(Path(folder, n)) for n in ("test.pem", "test.key"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out",
                    cert, "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True,
                   capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    return cert, key


CHECKS = {"syslog over UDP, with heartbeat": udp, "syslog over TCP": tcp, "syslog over TLS": tls,
          "Slack: retry after errors": slack, "Teams: cards": teams, "secrets, mentions, links, long text": secrets,
          "every kind of secret, both chats": every_secret, "forbidden addresses": private,
          "server down, then a restart": restart}


def run(check):
    if check is tls and not shutil.which("openssl"):
        return None, "skipped: openssl is not installed"
    with tempfile.TemporaryDirectory() as folder:
        return check(folder)


def main():
    start = time.monotonic()
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(run, CHECKS.values()))
    for name, (good, text) in zip(CHECKS, results, strict=True):
        print(f"{'SKIP' if good is None else 'PASS' if good else 'FAIL'}  {name:38} {text}")
    print(f"{time.monotonic() - start:.0f} seconds")
    return any(good is False for good, _ in results)


if __name__ == "__main__":
    sys.exit(main())
