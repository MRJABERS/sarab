"""
sarab watch: follows a growing log, like tail -f, and reports each finding as soon as it is written.
Findings can also go to a SIEM as CEF over syslog, or to a chat webhook (Slack, Teams and similar).
Handles log rotation: when the file is replaced or shrinks, it reads the end of the old one and starts again from the
top. With --state it also goes on where it stopped (see resume.py).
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

from . import __version__, net, resume
from .advice import ADVICE
from .checks import BY_ID
from .display import reveal
from .hashes import shown
from .readers import read_line
from .scan import scan
from .triage import ids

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
           "cs4Label": "todo", "cs4": a.todo, "cn1Label": "score", "cn1": finding.score, "externalId": ids(finding)[0]}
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

    def restore(self, messages):
        """Puts back what was waiting when Sarab stopped."""
        self.line.extend(m.encode() for m in messages[-self.WAITING:])

    def waiting(self):
        return [m.decode() for m in self.line]

    def close(self, kept=False):
        """One last try, then says what did not arrive. kept: what waits is in a state file."""
        self.next_try = 0.0
        self.flush()
        gone = self.lost + (0 if kept else len(self.line))
        if gone:
            print(f"{gone} findings did not reach the {self.name}.", file=sys.stderr)
        if kept and self.line:
            print(f"{len(self.line)} findings wait for the {self.name}. They are sent when you start Sarab again.",
                  file=sys.stderr)


class Syslog(Sender):
    """Sends CEF lines to a syslog server with an RFC 5424 header: HOST:PORT over UDP, tcp://HOST:PORT (RFC 6587), or
    tls://HOST:PORT encrypted (RFC 5425). UDP gives no sign that a message arrived."""
    name = "syslog server"
    RESOLVE = 300                       # seconds before the name is looked up again

    def __init__(self, address, private=False, clock=time.monotonic):
        super().__init__(clock)
        self.encrypted, self.stream = address.startswith("tls://"), address.startswith(("tls://", "tcp://"))
        host, _, port = address[6 if self.stream else 0:].rpartition(":")
        if not host or not (port.isascii() and port.isdigit() and 0 < int(port) < 65536) or "/" in host:
            raise ValueError("Write the syslog server as HOST:PORT, tcp://HOST:PORT or tls://HOST:PORT, "
                             "for example 10.0.0.5:514")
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
            if self.stream:
                if self.sock is not None and net.is_closed(self.sock):
                    self._drop()                        # else the first message after that would be lost without a sign
                if self.sock is None:
                    self.sock = net.connect(*self.target, self.private, self.encrypted)
                    if self.encrypted:
                        self.sock = net.tls(self.sock, self.target[0])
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

    def close(self, kept=False):
        super().close(kept)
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
    was emptied, and when it was emptied and has already grown past the old place. Then it first reads what it had not
    read of the old file, if the program that rotates the logs kept it."""
    KEEP = resume.KEEP                  # the last bytes read: if they changed, the file was written again

    def __init__(self, path, from_start=False, place=None):
        self.path, self.file, self.id, self.partial, self.number = path, None, None, b"", 0
        self.later, self.missed = [], False             # rotated files still to read; True if lines may be lost
        if place is None:
            self._open(from_start)
        else:
            self._resume(place)

    def _open(self, from_start):
        new = open(self.path, "rb", buffering=0)        # if this fails, the old file stays in use
        if self.file:
            self.file.close()
        self.file, self.pos, self.head, self.tail, self.number = new, 0, b"", b"", 0
        stat = os.fstat(new.fileno())
        self.id = (stat.st_dev, stat.st_ino)
        self.since = max(resume.newest(self.path), stat.st_mtime_ns - (stat.st_size > 0))
        if not from_start:
            self.pos = new.seek(0, os.SEEK_END)
            new.seek(0)
            self.head = new.read(min(self.pos, self.KEEP))
            new.seek(max(0, self.pos - self.KEEP))
            self.tail = new.read(min(self.pos, self.KEEP))
        self._settle()

    def _settle(self):
        """Everything read so far has been dealt with."""
        self.before = self.tail                         # the bytes before self.partial
        self.done = (self.pos, self.number, self.tail, self.head, self.since)

    def place(self):
        """How far the lines were read and dealt with, for resume.State."""
        return resume.place(*self.done)

    def _resume(self, spot):
        """Goes on from a place that was saved earlier."""
        self._open(from_start=True)
        self.number = spot["line"]
        size = os.fstat(self.file.fileno()).st_size
        if spot["position"] and size >= spot["position"] and resume.is_there(self.file, spot):
            self._go_to(spot)
            return
        old, self.later = resume.find(self.path, spot)
        if not spot["position"]:                        # the log was empty: files since then, and then this one
            self.number = 0
            if self.later:
                self.since = spot["since"]
                self._settle()
            return
        if old is None:                                 # deleted, or somewhere else
            self.missed, self.number = True, 0
            return
        self.file.close()
        self.file = old
        self._go_to(spot)
        self.id = None                                  # so lines() sees that this is not the file of today

    def _go_to(self, spot):
        self.pos = spot["position"]
        size = min(self.pos, self.KEEP)
        self.file.seek(0)
        self.head = self.file.read(size)
        self.file.seek(self.pos - size)
        self.tail = self.file.read(size)
        self._settle()

    def _changed(self):
        """"replaced", "rewritten" or None."""
        if self.later:                                  # found by _resume, before anything of this file was read
            return "rewritten" if self.id else "replaced"
        try:
            stat = os.stat(self.path)
        except OSError:
            return None                                 # gone for a moment during rotation: wait
        if (stat.st_dev, stat.st_ino) != self.id:
            return "replaced"
        if stat.st_size < self.pos or not self.pos and resume.older(self.path, self.since):
            return "rewritten"
        self.file.seek(0)
        if self.file.read(len(self.head)) != self.head:
            return "rewritten"
        self.file.seek(self.pos - len(self.tail))
        return "rewritten" if self.file.read(len(self.tail)) != self.tail else None

    def lines(self):
        changed = self._changed()
        if changed:
            if changed == "rewritten":                  # copied and then emptied: the end may be in the copy
                copy, self.later = resume.find(
                    self.path, resume.place(self.pos, self.number, self.tail, self.head, self.since))
                if copy:
                    self.file.close()
                    self.file = copy
            if changed == "replaced" or copy:
                yield from self._rest()                 # lines written just before the file was replaced
            yield from self._last()
            while self.later:
                yield from self._whole(self.later.pop(0))
            try:
                self._open(from_start=True)
            except OSError:
                return                                  # not there yet, or not readable: try again next time
        yield from self._added()

    def _last(self):
        """The old file will not grow, so its last line is complete."""
        if self.partial:
            self.number += 1
            line, self.partial = self.partial, b""
            yield from self._pieces(line)
            self._settle()

    def _rest(self):
        try:
            yield from self._added()
        except resume.UNREADABLE:                       # a damaged .gz
            self.missed = True

    def _whole(self, name):
        """A file that came and went while Sarab was not running."""
        try:
            file = resume.open_old(name)
        except OSError:
            self.missed = True
            return
        if self.file:
            self.file.close()
        # Not settled yet: until a line of this file is dealt with, the place is the end of the file before it.
        self.file, self.pos, self.head, self.tail, self.before, self.number, self.id = file, 0, b"", b"", b"", 0, None
        yield from self._rest()
        yield from self._last()

    def _added(self):
        self.file.seek(self.pos)
        while data := self.file.read(CHUNK):
            whole = self.before + self.partial + data
            at = len(self.before)
            self.pos += len(data)
            start = self.pos - len(whole)               # where whole begins in the file
            self.tail = whole[-self.KEEP:]
            if len(self.head) < self.KEEP:
                self.head = (self.head + data)[:self.KEEP]
            *complete, self.partial = whole[at:].split(b"\n")
            for line in complete:
                self.number += 1
                yield from self._pieces(line)
                at += len(line) + 1
                self.done = (start + at, self.number, whole[max(0, at - self.KEEP):at], self.head, self.since)
            while len(self.partial) > MAX_LINE:         # still the same line, so the number stays
                yield self.number + 1, self.partial[:MAX_LINE]
                self.partial = self.partial[MAX_LINE - OVERLAP:]
                at += MAX_LINE - OVERLAP
                self.done = (start + at, self.number, whole[max(0, at - self.KEEP):at], self.head, self.since)
            self.before = whole[max(0, at - self.KEEP):at]

    def _pieces(self, line):
        for start in range(0, max(1, len(line) - OVERLAP), MAX_LINE - OVERLAP):
            if line[start:start + MAX_LINE].strip():
                yield self.number, line[start:start + MAX_LINE]


def check_line(name, number, line, encoding=None, known=None):
    """The findings in one line of a log (JSON or text). known: see scan()."""
    # Read as a line of JSON or text, whatever the file is called: a CSV header is not repeated per line.
    return scan(((f"line {number}", fields) for _, fields in read_line(line, encoding)), known=known).findings


def follow(path, emit, from_start=False, interval=1.0, stop=lambda: False, encoding=None,
           idle=lambda: None, place=None, save=lambda place: None, ready=lambda: None):
    """Calls emit(finding) for every finding in lines added to path, until stop() is true, and idle() in between.
    place: where to go on, from save(place), which is called when lines have been dealt with.
    ready() is called once, when every line added from then on will be seen."""
    with open(path, "rb") as f:
        start = f.read(2)
    wide = (encoding or "").lower()
    if start in (b"\xff\xfe", b"\xfe\xff") or wide.startswith(("utf-16", "utf16", "utf-32", "utf32")):
        raise OSError("watch cannot follow UTF-16 logs, because their lines end differently. Use sarab scan.")
    codecs.lookup(encoding or "utf-8")                  # an unknown name gives a message now, not later
    follower, known = Follower(path, from_start, place), {}
    try:
        ready()
        while not stop():
            emitted = False
            for number, line in follower.lines():
                if emitted:                             # asking for the next line means the last one is done
                    save(follower.place())
                    emitted = False
                if stop():
                    break
                for finding in check_line(path, number, line, encoding, known):
                    emit(finding)
                    emitted = True
            if follower.missed:
                print(f"{reveal(str(path))}: the log was replaced and its old file is not here or is damaged, so some "
                      "lines may not have been checked.", file=sys.stderr)
                follower.missed = False
            idle()
            save(follower.place())
            time.sleep(interval)
    finally:
        follower.file.close()
