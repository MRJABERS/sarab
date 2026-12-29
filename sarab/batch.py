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


def open_log(name):
    """(a seekable binary stream, the name to use for the file type). "-" is standard input."""
    if name == "-":
        return io.BytesIO(sys.stdin.buffer.read()), "stdin"
    if name.lower().endswith(".gz"):
        return gzip.open(name, "rb"), name[:-3]
    return open(name, "rb"), name


class _Whole:
    """A file such as a cut-off .gz fails in the middle of reading. This turns that into a ReadError, so
    what was found before it is kept."""

    def __init__(self, records):
        self.records = records

    def __iter__(self):
        try:
            yield from self.records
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
            report = scan(_Whole(read(stream, kind, encoding)), limit=limit,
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
