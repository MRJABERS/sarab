"""
Speed and memory for each kind of file, on made-up ordinary logs.

    python tools/benchmark.py                about 10 MB of each kind
    python tools/benchmark.py --size 50      50 MB
    python tools/benchmark.py --evtx FILE    also a Windows event log of yours
    python tools/benchmark.py --against FOLDER --budget 1.3
                                             compare with another copy of Sarab on this same computer, and fail if
                                             this one needs more than 1.3 times its time or memory

Besides files it measures the start (loading Sarab and checking one text), `sarab watch` (reading a long log, and the
delay until a new line is reported), a program name with each 7th Unicode character in it, and an event with 99,000
spaces next to a hash.

Each kind runs in its own process, so one does not count the memory of another. The memory is the most the whole
process used, Python and the packages included (about 60 MB before it reads anything).
"""
import argparse
import csv
import gzip
import io
import json
import statistics
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KINDS = ("jsonl", "json", "csv", "log", "log.gz")
START, WATCH, DELAY, CHARACTERS, SPACES = "start", "watch", "delay", "characters", "spaces"
POLL = 0.01                                             # seconds between two looks at the file, to measure the delay
LINES = 40                                              # new lines to measure the delay with


def rows(size):
    """Ordinary events, half of them with Arabic in them, until there is enough text."""
    n = done = 0
    while done < size:
        name = f"تقرير {n}.docx" if n % 2 else f"report {n}.docx"
        row = {"time": f"2026-12-30T08:{n % 60:02}:00Z", "Image": f"C:\\Windows\\System32\\app{n % 700}.exe",
               "CommandLine": f'app{n % 700}.exe /open "C:\\Users\\u{n % 90}\\Documents\\{name}" /n:{n * 7919 % 99991}'}
        done += len(json.dumps(row, ensure_ascii=False).encode()) + 1
        n += 1
        yield row


def make(folder, kind, size):
    path = Path(folder, "sample." + kind)
    if kind == "json":
        text = json.dumps(list(rows(size)), ensure_ascii=False, indent=1)
    elif kind == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, ("time", "Image", "CommandLine"), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows(size))
        text = buffer.getvalue()
    elif kind == "jsonl":
        text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows(size))
    else:
        text = "".join(f"{r['time']} {r['Image']} {r['CommandLine']}\n" for r in rows(size))
    data = text.encode()
    path.write_bytes(gzip.compress(data) if kind.endswith(".gz") else data)
    return path, len(data)


def peak():
    """The most memory this process used, in MB."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD),
                        *((f"size{n}", ctypes.c_size_t) for n in range(8))]
        counters = Counters(cb=ctypes.sizeof(Counters))
        kernel = ctypes.WinDLL("kernel32")
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        ask = kernel.K32GetProcessMemoryInfo
        ask.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
        ask(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        return counters.size0 / 1e6                     # PeakWorkingSetSize
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024) / 1e6


def _watch(path):
    """Reads a whole log the way `sarab watch --from-start` does."""
    from sarab.watch import follow
    found, done = [], []
    # idle() is called when every line was read. stop() can be asked after each line.
    follow(path, found.append, True, interval=0, stop=lambda: bool(done), idle=lambda: done.append(1))
    return Path(path).read_bytes().count(b"\n"), len(found)


def _delay(path):
    """(lines, found, the middle one of the delays between writing a line and its finding)."""
    from sarab.watch import follow
    line = '{"Image": "C:\\\\Users\\\\x\\\\invoice\\u202efdp.exe"}\n'
    delays, written = [], [0.0]
    with open(path, "a", encoding="utf-8") as log:
        def write():
            written[0] = time.perf_counter()
            log.write(line)
            log.flush()

        def emit(finding):
            delays.append(time.perf_counter() - written[0])
            if len(delays) < LINES:
                write()

        def stop():
            if not written[0]:
                write()
            return len(delays) >= LINES or time.perf_counter() - start > 30
        start = time.perf_counter()
        follow(path, emit, False, interval=POLL, stop=stop)
    return LINES, len(delays), statistics.median(delays)


def _characters():
    """One text for every assigned character, inside the name of a program."""
    from sarab.scan import check_text
    count = found = 0
    for n in range(0x80, 0x110000, 7):
        if unicodedata.category(chr(n)) not in ("Cn", "Cs", "Co"):
            count += 1
            found += bool(check_text(f"power{chr(n)}shell.exe -nop -w hidden"))
    return count, found


def _spaces():
    from sarab.scan import scan
    name = "C:\\Users\\x\\invoice\u202efdp.exe"
    report = scan([("line 1", {"Image": name, "Message": f"SHA256{' ' * 99_000}{name}"})])
    return 1, report.total


def one(code, kind, path):
    sys.path.insert(0, code)
    # the time of the processor for this process alone, so other programs on the computer change little
    start, extra, error = time.process_time(), None, None
    from sarab.batch import scan_file
    from sarab.scan import check_text
    check_text("caf\u00e9 powershell \u2014x")              # the first text that is not English loads the tables
    if kind == START:
        extra, records, found = time.process_time() - start, 1, 0
    start = time.process_time()
    if kind == START:
        pass
    elif kind == WATCH:
        records, found = _watch(path)
    elif kind == DELAY:
        records, found, extra = _delay(path)
    elif kind == CHARACTERS:
        records, found = _characters()
    elif kind == SPACES:
        records, found = _spaces()
    else:
        _, report, error = scan_file(path)
        records, found = report.records, report.total
    print(json.dumps([extra or time.process_time() - start, peak(), records, found, error]))


def measure(code, kind, path):
    """[seconds, memory, records, found, error] of one run in its own process."""
    done = subprocess.run([sys.executable, __file__, "--code", str(code), "--one", kind, str(path)], check=True,
                          capture_output=True, text=True)
    return json.loads(done.stdout)


def samples(folder, size, evtx=None):
    """(kind, path, bytes of log or None)."""
    yield START, "", None
    for kind in KINDS:
        yield kind, *make(folder, kind, size)
    if evtx:
        yield "evtx", evtx, Path(evtx).stat().st_size
    path, size = make(folder, "jsonl", size)
    yield WATCH, path, size
    empty = Path(folder, "growing.jsonl")
    empty.write_bytes(b"")
    yield DELAY, empty, None
    yield CHARACTERS, "", None
    yield SPACES, "", None


def over(new, old, budget):
    """What costs more than the budget allows. Very short times say nothing, so 0.05 seconds and 20 MB are free."""
    out = []
    if new[0] > old[0] * budget + 0.05:
        out.append(f"{new[0] / old[0]:.2f} times the time")
    if new[1] > old[1] * budget + 20:
        out.append(f"{new[1] / old[1]:.2f} times the memory")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--size", type=float, default=10, help="MB of each kind")
    ap.add_argument("--code", default=str(ROOT), help="the folder with the sarab folder to measure")
    ap.add_argument("--evtx", help="also measure this Windows event log")
    ap.add_argument("--against", help="a folder with another version of Sarab to compare with")
    ap.add_argument("--budget", type=float, default=1.3, help="with --against: how many times slower is a failure")
    ap.add_argument("--repeat", type=int, default=1, help="runs of each kind; the fastest counts")
    ap.add_argument("--one", nargs=2, help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.one:
        one(a.code, *a.one)
        return 0
    print(f"{'kind':11}{'records':>9}{'seconds':>9}{'MB/s':>7}{'memory MB':>11}{'found':>7}"
          + (f"   {'before':>7}{'MB/s':>7}{'memory MB':>11}{'found':>7}" if a.against else ""))
    failed = 0
    with tempfile.TemporaryDirectory() as folder:
        for kind, path, size in samples(folder, a.size * 1e6, a.evtx):
            def show(run, size=size):
                speed = f"{size / 1e6 / run[0]:.2f}" if size else ""
                return f"{run[0]:9.3f}{speed:>7}{run[1]:11.0f}{run[3]:7}"
            old, new = None, None
            for _ in range(a.repeat):                   # in turns, so a busy moment of the computer slows down both
                if a.against:
                    old = min(filter(None, (old, measure(a.against, kind, path))))
                new = min(filter(None, (new, measure(a.code, kind, path))))
            problems = over(new, old, a.budget) if old else []
            failed += bool(problems)
            print(f"{kind:11}{new[2]:9}{show(new)}" + (f"  {show(old)}" if old else "")
                  + (f"  TOO MUCH: {', '.join(problems)}" if problems else "") + (f"  {new[4]}" if new[4] else ""),
                  flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
