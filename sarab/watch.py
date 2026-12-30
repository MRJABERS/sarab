"""
sarab watch: follows a growing log, like tail -f, and reports each finding as soon as it is written.
Findings can also go to a SIEM as CEF over syslog, or to a chat webhook (Slack, Teams and similar).
Handles log rotation: when the file is replaced or shrinks, it starts again from the top.
"""
import codecs
import json
import os
import re
import socket
import ssl
import sys
import time
from collections import deque
from datetime import datetime, timezone

from . import __version__, net
from .advice import ADVICE
from .checks import BY_ID
from .display import reveal
from .hashes import shown
from .readers import read_line
from .scan import scan

CEF_SEVERITY = {"high": 8, "medium": 5, "low": 3}
MAX_LINE = 1024 * 1024                  # a line longer than this is checked in pieces
CHUNK = 4 * 1024 * 1024                 # read this much at a time, so a big file does not fill the memory
OVERLAP = 1000                          # pieces share some bytes, so a trick at the cut is still seen


def _header(text):
    return str(text).replace("\\", "\\\\").replace("|", "\\|")


def _value(text):
    return (str(text).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


def cef(name, finding):
    """One finding as a CEF line. Everything from the log is revealed first, so no hidden or control
    characters reach the SIEM, and CEF's special characters are escaped."""
    c, a = BY_ID[finding.check], ADVICE[finding.check]
    ext = {"msg": reveal(finding.text), "fname": reveal(name), "cs1Label": "field", "cs1": reveal(finding.field),
           "cs2Label": "where", "cs2": reveal(finding.where), "cs3Label": "technique", "cs3": a.technique,
           "cs4Label": "todo", "cs4": a.todo, "cn1Label": "score", "cn1": finding.score}
    for f in shown(finding.files):                      # only the disguised file: fileHash has no room for a name
        if f["flagged"]:
            ext["fileHash"] = f["hash"]
            break
    extension = " ".join(f"{k}={_value(v)}" for k, v in ext.items())
    return (f"CEF:0|MRJABERS|Sarab|{_header(__version__)}|{_header(c.id)}|{_header(c.title)}|"
            f"{CEF_SEVERITY[finding.severity]}|{extension}")


class Sender:
    """Sends one message after another. If the other side does not answer, messages wait in line and Sarab tries again
    after 1, 2, 4... seconds, at most 5 minutes. Meanwhile it keeps reading the log."""
    WAITING = 1000                      # more than this and the oldest are dropped, so memory stays small
    LONGEST = 300
    name = "server"

    def __init__(self, clock=time.monotonic):
        self.clock, self.line, self.failures, self.next_try, self.lost = clock, deque(), 0, 0.0, 0

    def deliver(self, message):
        """None if it was sent, or (the problem, seconds to wait or None, True if trying again can help)."""
        raise NotImplementedError

    def add(self, message):
        self.line.append(message)
        if len(self.line) > self.WAITING:
            self.line.popleft()
            self.lost += 1
        self.flush()

    def flush(self):
        """Sends what is waiting, unless it is too early to try again."""
        while self.line and self.clock() >= self.next_try:
            problem = self.deliver(self.line[0])
            if problem is None:
                self.line.popleft()
                self.failures = 0
                continue
            text, wait, again = problem
            if again:
                delay = min(self.LONGEST, max(wait or 0, 2 ** min(self.failures, 9)))
                self.failures += 1
                self.next_try = self.clock() + delay
                then = f"trying again in {delay} seconds"
            else:
                self.line.popleft()
                self.lost += 1
                then = "this finding was not sent"
            print(f"The {self.name} did not answer ({reveal(text)}): {then}.", file=sys.stderr)

    def close(self):
        """One last try, then says what did not arrive."""
        self.next_try = 0.0
        self.flush()
        if self.line or self.lost:
            print(f"{len(self.line) + self.lost} findings did not reach the {self.name}.", file=sys.stderr)


class Syslog(Sender):
    """Sends CEF lines to a syslog server with an RFC 5424 header: HOST:PORT over UDP, or tls://HOST:PORT encrypted
    (RFC 5425). UDP gives no sign that a message arrived."""
    name = "syslog server"
    RESOLVE = 300                       # seconds before the name is looked up again

    def __init__(self, address, private=False, clock=time.monotonic):
        super().__init__(clock)
        self.encrypted = address.startswith("tls://")
        host, _, port = address.removeprefix("tls://").rpartition(":")
        if not host or not (port.isascii() and port.isdigit() and 0 < int(port) < 65536) or "/" in host:
            raise ValueError("Write the syslog server as HOST:PORT or tls://HOST:PORT, for example 10.0.0.5:514")
        self.target, self.private = (host.strip("[]"), int(port)), private
        self.sock, self.to, self.found = None, None, 0.0
        self.host = re.sub(r"[^!-~]", "-", socket.gethostname())[:255] or "-"
        try:
            net.resolve(*self.target, private, self.encrypted)
        except net.Refused as e:
            raise ValueError(f"The syslog server was refused: {e}.") from None
        except OSError:
            pass                                        # no network yet: it is checked again when sending

    def send(self, line, severity):
        priority = 8 + {"high": 2, "medium": 4, "low": 5}[severity]          # facility user, critical/warning/notice
        stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        message = f"<{priority}>1 {stamp} {self.host} sarab - - - {line}".encode("utf-8", "replace")
        # UDP has no room for more. Cut between two characters, not inside one.
        self.add(message[:65000].decode("utf-8", "ignore").encode())

    def _drop(self):
        if self.sock:
            self.sock.close()
        self.sock = None

    def deliver(self, message):
        try:
            if self.encrypted:
                if self.sock is None:
                    self.sock = net.tls(net.connect(*self.target, self.private), self.target[0])
                self.sock.sendall(str(len(message)).encode() + b" " + message)
            else:
                if self.sock is None or self.clock() - self.found > self.RESOLVE:
                    self._drop()
                    family, self.to = net.resolve(*self.target, self.private, False, socket.SOCK_DGRAM)[0]
                    self.sock, self.found = socket.socket(family, socket.SOCK_DGRAM), self.clock()
                self.sock.sendto(message, self.to)
            return None
        except OSError as e:
            self._drop()
            return str(e), None, not isinstance(e, (net.Refused, ssl.SSLCertVerificationError))

    def close(self):
        super().close()
        if self.encrypted and self.sock:
            try:                                        # closing without a goodbye can throw away the last messages
                self.sock.unwrap().close()
            except (OSError, ValueError):
                pass
        self._drop()


class Webhook(Sender):
    """Posts a short message per finding as JSON {"text": ...}, which Slack and Teams accept.
    At most `per_minute` messages a minute, so a flood of findings cannot flood the chat."""
    name = "webhook"
    WAITING = 100

    def __init__(self, url, per_minute=20, private=False, clock=time.monotonic):
        super().__init__(clock)
        self.poster = net.Poster(url, private)
        self.per_minute, self.sent, self.held = per_minute, [], 0

    def send(self, name, finding):
        now = self.clock()
        self.sent = [t for t in self.sent if now - t < 60]
        if len(self.sent) >= self.per_minute:
            self.held += 1
            return
        self.sent.append(now)
        c = BY_ID[finding.check]
        more = f" ({self.held} more findings were not posted)" if self.held else ""
        self.held = 0
        text = (f"Sarab {finding.severity.upper()}: {c.title} in {reveal(name)}, {reveal(finding.where)}, "
                f"{reveal(finding.field)}: {reveal(finding.text)[:300]}{more}")
        # Slack reads <!channel> as a command and tells everyone, so text from a log must not contain it.
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self.add(json.dumps({"text": text}).encode())

    def deliver(self, message):
        return self.poster.post(message)


class Follower:
    """Reads the lines added to a file since the last call. Notices when the file was replaced by a new one, when it
    was emptied, and when it was emptied and has already grown past the old place."""
    KEEP = 256                          # the last bytes read: if they changed, the file was written again

    def __init__(self, path, from_start=False):
        self.path, self.file, self.id, self.partial, self.number = path, None, None, b"", 0
        self._open(from_start)

    def _open(self, from_start):
        new = open(self.path, "rb", buffering=0)        # if this fails, the old file stays in use
        if self.file:
            self.file.close()
        self.file, self.pos, self.tail = new, 0, b""
        stat = os.fstat(new.fileno())
        self.id = (stat.st_dev, stat.st_ino)
        if not from_start:
            self.pos = new.seek(0, os.SEEK_END)
            new.seek(max(0, self.pos - self.KEEP))
            self.tail = new.read(min(self.pos, self.KEEP))

    def _changed(self):
        """"replaced", "rewritten" or None."""
        try:
            stat = os.stat(self.path)
        except OSError:
            return None                                 # gone for a moment during rotation: wait
        if (stat.st_dev, stat.st_ino) != self.id:
            return "replaced"
        if stat.st_size < self.pos:
            return "rewritten"
        self.file.seek(self.pos - len(self.tail))
        return "rewritten" if self.file.read(len(self.tail)) != self.tail else None

    def lines(self):
        changed = self._changed()
        if changed:
            if changed == "replaced":
                yield from self._added()                # lines written just before the file was replaced
            if self.partial:                            # the old file will not grow, so its last line is complete
                self.number += 1
                yield from self._pieces(self.partial)
                self.partial = b""
            try:
                self._open(from_start=True)
            except OSError:
                return                                  # not there yet, or not readable: try again next time
            self.number = 0
        yield from self._added()

    def _added(self):
        self.file.seek(self.pos)
        while data := self.file.read(CHUNK):
            self.pos += len(data)
            self.tail = (self.tail + data)[-self.KEEP:]
            *complete, self.partial = (self.partial + data).split(b"\n")
            for line in complete:
                self.number += 1
                yield from self._pieces(line)
            while len(self.partial) > MAX_LINE:         # still the same line, so the number stays
                yield self.number + 1, self.partial[:MAX_LINE]
                self.partial = self.partial[MAX_LINE - OVERLAP:]

    def _pieces(self, line):
        for start in range(0, max(1, len(line) - OVERLAP), MAX_LINE - OVERLAP):
            if line[start:start + MAX_LINE].strip():
                yield self.number, line[start:start + MAX_LINE]


def check_line(name, number, line, encoding=None, known=None):
    """The findings in one line of a log (JSON or text). known: see scan()."""
    # Read as a line of JSON or text, whatever the file is called: a CSV header is not repeated per line.
    return scan(((f"line {number}", fields) for _, fields in read_line(line, encoding)), known=known).findings


def follow(path, emit, from_start=False, interval=1.0, stop=lambda: False, encoding=None,
           idle=lambda: None):
    """Calls emit(finding) for every finding in lines added to path, until stop() is true, and idle() in between."""
    with open(path, "rb") as f:
        start = f.read(2)
    wide = (encoding or "").lower()
    if start in (b"\xff\xfe", b"\xfe\xff") or wide.startswith(("utf-16", "utf16", "utf-32", "utf32")):
        raise OSError("watch cannot follow UTF-16 logs, because their lines end differently. Use sarab scan.")
    codecs.lookup(encoding or "utf-8")                  # an unknown name gives a message now, not later
    follower, known = Follower(path, from_start), {}
    try:
        while not stop():
            for number, line in follower.lines():
                for finding in check_line(path, number, line, encoding, known):
                    emit(finding)
            idle()
            time.sleep(interval)
    finally:
        follower.file.close()
