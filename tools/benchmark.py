"""
Speed and memory for each kind of file, on made-up ordinary logs.

    python tools/benchmark.py                about 10 MB of each kind
    python tools/benchmark.py --size 50      50 MB
    python tools/benchmark.py --code FOLDER  measure another copy of Sarab, to compare versions

Each kind runs in its own process, so one does not count the memory of another. The memory is the most the whole
process used, Python and the packages included (about 60 MB before it reads anything).
"""
import argparse
import csv
import gzip
import io
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KINDS = ("jsonl", "json", "csv", "log", "log.gz")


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


def one(code, path):
    sys.path.insert(0, code)
    from sarab.batch import scan_file
    start = time.perf_counter()
    _, report, error = scan_file(path)
    print(json.dumps([time.perf_counter() - start, peak(), report.records, report.total, error]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--size", type=float, default=10, help="MB of each kind")
    ap.add_argument("--code", default=str(ROOT), help="the folder with the sarab folder to measure")
    ap.add_argument("--one", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.one:
        one(a.code, a.one)
        return
    print(f"{'kind':8} {'records':>8} {'seconds':>8} {'MB a second':>12} {'memory MB':>10} {'found':>6}")
    with tempfile.TemporaryDirectory() as folder:
        for kind in KINDS:
            path, size = make(folder, kind, a.size * 1e6)
            done = subprocess.run([sys.executable, __file__, "--code", a.code, "--one", str(path)], check=True,
                                  capture_output=True, text=True)
            seconds, memory, records, found, error = json.loads(done.stdout)
            speed = size / 1e6 / seconds
            print(f"{kind:8} {records:8} {seconds:8.1f} {speed:12.2f} {memory:10.0f} {found:6} {error or ''}")


if __name__ == "__main__":
    main()
