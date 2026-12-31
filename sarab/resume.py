"""
Where `sarab watch --state FILE` keeps its place, so a restart loses no line and repeats no finding.

The file holds how far the log was read, fingerprints of the first 256 bytes and of the 256 bytes before that place, and
the findings that a SIEM or chat has not taken yet. Those contain text from the log, so only the user who runs Sarab may
read the file. Nothing is kept unless --state is given.

Logs are renamed, copied and packed by other programs (log rotation). The number of a file on the disk is not enough to
find it again, so the fingerprints decide: a file is the same one if the same bytes are at both places.
"""
import gzip
import hashlib
import json
import os
import re
import zlib

VERSION = 1
KEEP = 256                              # bytes in each fingerprint
UNREADABLE = (OSError, EOFError, zlib.error)


class StateError(Exception):
    """The state file cannot be used. The message says why."""


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def place(pos, number, before, head, since=0):
    """A place in a log: how many bytes were read, the line number, the bytes before it, and the first bytes of the
    file. since: this file and the ones after it were written after this time. It is taken from the dates of the files,
    because the clock of the computer that writes them can be another one."""
    return {"position": pos, "line": number, "before": fingerprint(before), "start": fingerprint(head[:pos]),
            "since": since}


def is_there(file, spot):
    """True if an open file has the same first bytes, and the same bytes before the place."""
    size = min(KEEP, spot["position"])
    try:
        file.seek(0)
        if fingerprint(file.read(size)) != spot["start"]:
            return False
        file.seek(spot["position"] - size)
        return fingerprint(file.read(size)) == spot["before"]
    except UNREADABLE:
        return False


def _rotated(path):
    """[(time written, path)] of the rotated files of a log, the oldest first."""
    folder, name = os.path.split(os.path.abspath(path))
    stem, ending = os.path.splitext(name)
    shape = re.compile(rf"(?:{re.escape(name)}[._-]\d[\dT._-]*|{re.escape(stem)}[._-]\d[\dT._-]*{re.escape(ending)})"
                       r"(?:\.gz)?", re.I if os.name == "nt" else 0)
    found = []
    try:
        for entry in os.scandir(folder):
            if entry.name != name and shape.fullmatch(entry.name) and entry.is_file():
                found.append((entry.stat().st_mtime_ns, entry.path))
    except OSError:
        pass
    return sorted(found)


def newest(path):
    """When the newest rotated file was written, or 0."""
    return max((written for written, _ in _rotated(path)), default=0)


def older(path, since=0):
    """The rotated files of a log, the oldest first: app.log.1, app.log.2.gz, app.log-20261230, app-2026-12-30.log.
    since: only files that were written after this time."""
    return [p for written, p in _rotated(path) if written > since]


def open_old(path):
    return gzip.open(path, "rb") if path.lower().endswith(".gz") else open(path, "rb")


def find(path, spot):
    """(the open file that holds the place, the files after it) among the rotated files, or (None, [])."""
    if not spot["position"]:                            # nothing was read, so every file written since then is new
        return None, older(path, spot["since"])
    # Many logs start with the same words every day, so after only a few bytes several files fit. The dates decide then:
    # the first one written since that time. If a program changed the dates, the newest one, so nothing is read again.
    files = _rotated(path)
    old = sum(written <= spot["since"] for written, _ in files)
    for n in (*range(old, len(files)), *range(old - 1, -1, -1)):
        try:
            file = open_old(files[n][1])
        except OSError:
            continue
        if is_there(file, spot):
            return file, [name for _, name in files[n + 1:]]
        file.close()
    return None, []


def read(path):
    """Raises StateError if this is not a state file that Sarab can use."""
    try:
        with open(path, encoding="utf-8") as f:
            log = json.load(f)["log"]
        State(path, str(log))
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        raise StateError(f"it cannot be used ({type(e).__name__}). Delete it to start again") from e


class State:
    def __init__(self, path, log):
        self.path, self.log = str(path), os.path.normcase(os.path.abspath(log))
        self.place, self.waiting, self.saved, self.problem = None, {}, None, False
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError) as e:
            raise StateError(f"The state file {path} cannot be read: {e}. Delete it to start again") from e
        self._check(data)
        self.place, self.waiting = data["place"], data["waiting"]

    def _check(self, data):
        if not isinstance(data, dict) or data.get("version") != VERSION:
            raise StateError(f"{self.path} is not a state file of this version of Sarab. Choose another name")
        if data.get("log") != self.log:
            raise StateError(f"The state file {self.path} belongs to another log. Give each log its own state file")
        spot, waiting = data.get("place"), data.get("waiting")
        good = (isinstance(spot, dict)
                and all(type(spot.get(k)) is int and 0 <= spot[k] < 2**63 for k in ("position", "line", "since"))
                and all(isinstance(spot.get(k), str) for k in ("before", "start"))
                and isinstance(waiting, dict)
                and all(isinstance(v, list) and all(isinstance(m, str) for m in v) for v in waiting.values()))
        if not good:
            raise StateError(f"The state file {self.path} is damaged. Delete it to start again")

    def save(self, spot, waiting):
        """Writes a new file and puts it in place of the old one, so a crash leaves one of the two whole. Returns the
        problem, once, if that does not work: a full disk must not stop the watching."""
        data = {"version": VERSION, "log": self.log, "place": spot, "waiting": waiting}
        if data == self.saved:
            return None
        new = self.path + ".new"
        try:
            if os.path.lexists(new):                    # left by a crash
                os.unlink(new)
            with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(new, self.path)
        except OSError as e:
            first, self.problem = not self.problem, True
            return f"The state file {self.path} could not be written: {e}" if first else None
        self.saved, self.problem = data, False
        return None
