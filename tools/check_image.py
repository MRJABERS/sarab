"""
Runs the finished container the way a careful team would: read-only, without network, without any rights.

    docker build -t sarab .
    python tools/check_image.py sarab
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import __version__  # noqa: E402
from sarab.readers import read  # noqa: E402
from sarab.scan import scan  # noqa: E402

STRICT = ("--read-only", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--memory", "512m", "--pids-limit", "100")


def run(image, *command, data, mode="ro", entry=None):
    p = subprocess.run(["docker", "run", "--rm", *STRICT, "-v", f"{data}:/data:{mode}",
                        *(["--entrypoint", entry] if entry else []), image, *command],
                       capture_output=True, text=True, encoding="utf-8", timeout=300)
    return p.returncode, p.stdout, p.stderr


def main(image):
    bad = []

    def expect(name, got, wanted):
        print("ok " if got == wanted else "BAD", name)
        if got != wanted:
            bad.append(f"{name}: {got!r}, not {wanted!r}")

    with tempfile.TemporaryDirectory(dir=ROOT) as folder:       # Docker Desktop can always see the project folder
        data = Path(folder)
        data.chmod(0o777)                                       # noqa: S103  the user in the container has another number
        expect("version", run(image, "--version", data=data)[:2], (0, f"sarab {__version__}\n"))
        expect("a normal user", run(image, "-u", data=data, entry="id")[1].strip(), "1000")
        expect("nothing to install with", run(image, "-c", "import pip", data=data, entry="python")[0], 1)
        expect("export", run(image, "export", "events.jsonl", data=data, mode="rw")[0], 0)
        (data / "events2.jsonl").write_bytes((data / "events.jsonl").read_bytes())
        with open(data / "events.jsonl", "rb") as f:            # the same file, read outside the container
            wanted = [(f.check, f.where, f.field) for f in scan(read(f, "events.jsonl")).findings]
        for jobs in ("1", "2"):
            options = ("--jobs", jobs, "--format", "json", "--fail-on", "high")
            code, out, _ = run(image, "scan", "/data", *options, data=data)
            expect(f"scan with {jobs} jobs", code, 1)
            found = [(f["check"], f["where"], f["field"]) for f in map(json.loads, out.splitlines())]
            expect(f"the same findings as outside, {jobs} jobs", found, wanted * 2)
        outside = "/home/sarab/x"
        expect("no writing outside /data", run(image, "scan", "events.jsonl", "--out", outside, data=data)[0], 2)
        code, out, _ = run(image, "watch", "events.jsonl", "--from-start", "--format", "json", "--stop-after", "5",
                             data=data)
        expect("watch", (code, bool(out)), (0, True))
        (data / "clean.py").write_text("x = 1\n", encoding="utf-8")
        expect("code", run(image, "code", "clean.py", "--fail-on", "low", data=data)[0], 0)
        lab = run(image, "-c", "import sarab, pathlib; print(sorted({p.suffix for p in "
                  "pathlib.Path(sarab.__file__).parent.rglob('*') if p.is_file()}))", data=data, entry="python")[1]
        expect("only the files of the package", lab.strip(), "['.html', '.json', '.py', '.pyc', '.yml']")
    if bad:
        sys.exit("\n".join(bad))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sarab")
