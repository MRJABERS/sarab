"""
Many files at once: folders, wildcards, gzip-compressed logs, and several processes in parallel.
Rotated logs are usually stored as app.log.1.gz and so on, so .gz files are opened directly.
"""
import errno
import glob
import gzip
import io
import os
import sys
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import allow, config
from .readers import ReadError, read
from .scan import scan

LOG_ENDINGS = (".log", ".txt", ".json", ".jsonl", ".ndjson", ".csv", ".evtx", ".out", ".audit")
# Logs that usually have no ending: /var/log/syslog, access_log and so on.
LOG_NAMES = ("syslog", "messages", "secure", "maillog", "kern", "dmesg", "cron", "_log")
GROWN, GROWTH = 256 * 1024 * 1024, 500       # bytes, and times the stored size. Text logs shrink about 10 times
SKIP_FOLDERS = {".git", "node_modules", ".venv", "venv", "__pycache__"}


def is_log(path):
    name = path.name.lower()
    if name.endswith(".gz"):
        name = name[:-3]
    # Rotated logs: app.log.1, app.log.2.gz, app.log-20261229
    stem = name.rstrip("0123456789.-_") if name[-1:].isdigit() else name
    return stem.endswith(LOG_ENDINGS) or stem.endswith(LOG_NAMES)


def expand(names):
    """The files to scan, in a fixed order. Folders are searched for log files; wildcards are expanded
    here too, because the Windows command prompt does not do it."""
    out = []
    for name in names:
        if name == "-":
            out.append(name)
        elif any(ch in name for ch in "*?[") and not Path(name).exists():
            out += sorted(glob.glob(name, recursive=True)) or [name]
        elif Path(name).is_dir():
            for root, folders, files in os.walk(name):
                folders[:] = sorted(f for f in folders if f not in SKIP_FOLDERS)
                out += [str(Path(root, f)) for f in sorted(files) if is_log(Path(root, f))]
        else:
            out.append(name)
    return out


class _Gzip(gzip.GzipFile):
    """Stops at a file that grows far more than a log can: a "gzip bomb" of 1 MB can hold 1 GB of nothing."""

    def __init__(self, name):
        self.stored = os.path.getsize(name)
        super().__init__(name, "rb")
        self.broken = None

    def _checked(self, data):
        if self.tell() > GROWN and self.tell() > self.stored * GROWTH:
            raise ReadError(f"This .gz file grows to more than {GROWTH} times its size, which no normal log does. "
                            "Sarab stopped there. If you trust it, unpack it first.")
        return data

    def read(self, size=-1):
        parts, left = [], sys.maxsize if size is None or size < 0 else size
        while left > 0 and (part := self.read1(min(left, 1024 * 1024))):
            parts.append(part)
            left -= len(part)
        return b"".join(parts)

    def read1(self, size=-1):
        """A damaged file ends where the damage is, and the error is kept for _Whole. Raising it here would lose what
        was read just before: up to all of a small file, or the last line of a big one."""
        if self.broken:
            return b""
        try:
            return self._checked(super().read1(size))
        except (OSError, EOFError, zlib.error, ReadError) as e:
            self.broken = e
            return b""

    def readinto(self, b):
        """Python 3.15 has its own readinto, which goes around the two above and so around the limit."""
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)

    def readinto1(self, b):
        data = self.read1(len(b))
        b[:len(data)] = data
        return len(data)

    def seek(self, offset, whence=0):
        self.broken = None
        return super().seek(offset, whence)


class _Pipe(io.BufferedIOBase):
    """Standard input, read as it arrives. Only the start is kept, so read() can go back to it once."""

    def __init__(self, stream):
        self.stream, self.pos, self.head = stream, 0, stream.read(65536)

    def readable(self):
        return True

    def read(self, size=-1):
        start = self.head[self.pos:] if size is None or size < 0 else self.head[self.pos:self.pos + size]
        self.pos += len(start)
        if size is None or size < 0:
            return start + self.stream.read()
        return start or self.stream.read(size)

    read1 = read

    def seek(self, offset, whence=0):
        if offset or whence or self.pos > len(self.head):
            raise io.UnsupportedOperation("seek")
        self.pos = 0
        return 0


def open_log(name):
    """(a seekable binary stream, the name to use for the file type). "-" is standard input."""
    if name == "-":
        pipe = _Pipe(sys.stdin.buffer)
        # the .evtx reader jumps around in the file, so it needs all of it
        return (io.BytesIO(pipe.read()) if pipe.head.startswith(b"ElfFile\x00") else pipe), "stdin"
    if name.lower().endswith(".gz"):
        return _Gzip(name), name[:-3]
    return open(name, "rb"), name


class _Whole:
    """The records, and then a ReadError if the file, such as a cut-off .gz, could not be read to its end. So what was
    found before that place is kept."""

    def __init__(self, records, stream):
        self.records, self.stream = records, stream

    def __iter__(self):
        try:
            yield from self.records
            if broken := getattr(self.stream, "broken", None):
                raise broken
        except (OSError, EOFError, zlib.error) as e:
            raise ReadError(f"The file is damaged or cut off: {e}") from e


def scan_file(name, encoding=None, limit=200, rules=None, custom=None):
    """(name, report, error message or None). Runs in a worker process. The report is None when nothing
    could be read; a file that is damaged halfway gives both what was found before and the message.
    custom: a team's own (checks, advice), added here because a new process starts without them."""
    if custom:
        config.install(*custom)
    try:
        stream, kind = open_log(name)
        with stream:
            report = scan(_Whole(read(stream, kind, encoding), stream), limit=limit,
                          allow=(lambda f, file: allow.reason(rules, f, file)) if rules else None, file=name)
        return name, report, report.problem or None
    except (OSError, EOFError, zlib.error, ReadError) as e:
        if os.name == "nt" and getattr(e, "errno", None) == errno.EINVAL:
            return name, None, ("Windows would not open this file. Antivirus often blocks logs that hold attack "
                                "commands: check its history.")
        return name, None, str(e) or type(e).__name__
    except Exception as e:                              # a bug in Sarab: say so, and go on with the other files
        return name, None, f"Sarab failed on this file, please report it: {type(e).__name__}: {str(e)[:200]}"


def scan_files(names, encoding=None, limit=200, rules=None, jobs=1, custom=None):
    """Scans every file, in parallel when jobs > 1, and gives the results in the order of names."""
    if jobs <= 1 or len(names) < 2 or "-" in names:
        return [scan_file(n, encoding, limit, rules, custom) for n in names]
    with ProcessPoolExecutor(max_workers=min(jobs, len(names))) as pool:
        return list(pool.map(scan_file, names, [encoding] * len(names), [limit] * len(names),
                             [rules] * len(names), [custom] * len(names)))


def default_jobs():
    return max(1, min(8, (os.cpu_count() or 2) - 1))
