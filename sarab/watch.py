"""
sarab watch: follows a growing log, like tail -f, and reports each finding as soon as it is written.
Findings can also go to a SIEM as CEF over syslog, or to a chat webhook (Slack, Teams and similar).
Handles log rotation: when the file is replaced or shrinks, it starts again from the top.
"""
import codecs
import http.client
import json
import os
import socket
import sys
import time
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import __version__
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


class Syslog:
    """Sends CEF lines to a syslog server over UDP, with an RFC 5424 header."""

    def __init__(self, address):
        host, _, port = address.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("Write the syslog server as HOST:PORT, for example 10.0.0.5:514")
        self.target = (host.strip("[]"), int(port))
        family = socket.AF_INET6 if ":" in self.target[0] else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.host = socket.gethostname()

    def send(self, line, severity):
        priority = 8 + {"high": 2, "medium": 4, "low": 5}[severity]          # facility user, critical/warning/notice
        stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        message = f"<{priority}>1 {stamp} {self.host} sarab - - - {line}"
        try:
            self.sock.sendto(message.encode("utf-8", "replace")[:65000], self.target)
        except OSError as e:                            # the network is down for a moment: keep watching
            print(f"The syslog server could not be reached: {e}", file=sys.stderr)


class Webhook:
    """Posts a short message per finding as JSON {"text": ...}, which Slack and Teams accept.
    At most `per_minute` messages a minute, so a flood of findings cannot flood the chat."""

    def __init__(self, url, per_minute=20):
        if urlparse(url).scheme not in ("https", "http"):
            raise ValueError("The webhook must be an http or https address")
        self.url, self.per_minute, self.sent, self.held = url, per_minute, [], 0

    def send(self, name, finding):
        now = time.monotonic()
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
        # The address was checked to be http or https in __init__.
        request = urllib.request.Request(self.url, json.dumps({"text": text}).encode(),  # noqa: S310
                                         {"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(request, timeout=5).close()  # noqa: S310
        except (OSError, http.client.HTTPException, ValueError) as e:
            print(f"The webhook did not answer: {e}", file=sys.stderr)


class Follower:
    """Reads the lines added to a file since the last call."""

    def __init__(self, path, from_start=False):
        self.path, self.file, self.id, self.partial, self.number = path, None, None, b"", 0
        self._open(from_start)

    def _open(self, from_start):
        new = open(self.path, "rb")                     # if this fails, the old file stays in use
        if self.file:
            self.file.close()
        self.file = new
        stat = os.fstat(self.file.fileno())
        self.id = (stat.st_dev, stat.st_ino)
        if not from_start:
            self.file.seek(0, os.SEEK_END)

    def _rotated(self):
        try:
            stat = os.stat(self.path)
        except OSError:
            return False                                # gone for a moment during rotation: wait
        return (stat.st_dev, stat.st_ino) != self.id or stat.st_size < self.file.tell()

    def lines(self):
        if self._rotated():
            yield from self._added(last=True)           # lines written just before the file was replaced
            try:
                self._open(from_start=True)
            except OSError:
                return                                  # not there yet, or not readable: try again next time
            self.partial, self.number = b"", 0
        yield from self._added()

    def _added(self, last=False):
        while data := self.file.read(CHUNK):
            *complete, self.partial = (self.partial + data).split(b"\n")
            for line in complete:
                self.number += 1
                yield from self._pieces(line)
            while len(self.partial) > MAX_LINE:         # still the same line, so the number stays
                yield self.number + 1, self.partial[:MAX_LINE]
                self.partial = self.partial[MAX_LINE - OVERLAP:]
        if last:                                        # the old file will not grow, so its last line is complete
            self.number += 1
            yield from self._pieces(self.partial)
            self.partial = b""

    def _pieces(self, line):
        for start in range(0, max(1, len(line) - OVERLAP), MAX_LINE - OVERLAP):
            if line[start:start + MAX_LINE].strip():
                yield self.number, line[start:start + MAX_LINE]


def check_line(name, number, line, encoding=None):
    """The findings in one line of a log (JSON or text)."""
    # Read as a line of JSON or text, whatever the file is called: a CSV header is not repeated per line.
    return scan((f"line {number}", fields) for _, fields in read_line(line, encoding)).findings


def follow(path, emit, from_start=False, interval=1.0, stop=lambda: False, encoding=None):
    """Calls emit(finding) for every finding in lines added to path, until stop() is true."""
    with open(path, "rb") as f:
        start = f.read(2)
    wide = (encoding or "").lower()
    if start in (b"\xff\xfe", b"\xfe\xff") or wide.startswith(("utf-16", "utf16", "utf-32", "utf32")):
        raise OSError("watch cannot follow UTF-16 logs, because their lines end differently. Use sarab scan.")
    codecs.lookup(encoding or "utf-8")                  # an unknown name gives a message now, not later
    follower = Follower(path, from_start)
    try:
        while not stop():
            for number, line in follower.lines():
                for finding in check_line(path, number, line, encoding):
                    emit(finding)
            time.sleep(interval)
    finally:
        follower.file.close()
