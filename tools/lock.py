"""
Writes requirements-lock.txt: the exact versions of everything Sarab needs, with the hash of every file on PyPI.
The GitHub Action, the Docker image and the Windows app install from it, so a changed or replaced package stops the
installation. tools/app/requirements-lock.txt is the same for the program that builds the Windows app.

    python tools/lock.py            look for new versions and write the file
    python tools/lock.py --check    only check that the files still fit pyproject.toml and BUILDER
"""
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK, APP_LOCK = ROOT / "requirements-lock.txt", ROOT / "tools" / "app" / "requirements-lock.txt"
BUILDER = ["pyinstaller==6.22.3"]
PLATFORMS = (*[[f"{kind}_{chip}" for kind in ("manylinux2014", *(f"manylinux_2_{n}" for n in range(17, 40)))]
               for chip in ("x86_64", "aarch64")], ["win_amd64"], [f"macosx_{n}_0_arm64" for n in range(11, 16)])
PYTHON = "3.12"                                         # of the Action and the Docker image


def wanted():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return project["project"]["dependencies"] + project["build-system"]["requires"]


def resolve(names, wanted):
    """{name: version} that pip picks for one kind of computer."""
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder, "report.json")
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--dry-run", "--ignore-installed",
                        "--python-version", PYTHON, *(f"--platform={n}" for n in names), "--only-binary=:all:",
                        "--target", folder, "--report", str(report), *wanted], check=True)
        items = json.loads(report.read_text(encoding="utf-8"))["install"]
    return {re.sub(r"[-_.]+", "-", i["metadata"]["name"]).lower(): i["metadata"]["version"] for i in items}


def hashes(name, version):
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=60) as answer:                 # noqa: S310  always https
        return sorted({f["digests"]["sha256"] for f in json.load(answer)["urls"] if not f["yanked"]})


def write():
    found = {}
    for platform in PLATFORMS:
        for name, version in resolve(platform, wanted()).items():
            if found.setdefault(name, version) != version:
                sys.exit(f"{name} has different versions on different computers: {found[name]} and {version}")
    save(LOCK, found)
    exact = [f"{name}=={version}" for name, version in found.items()]      # what both need has one version
    save(APP_LOCK, {n: v for n, v in resolve(["win_amd64"], BUILDER + exact).items() if n not in found})


def save(path, found):
    lines = [f"# Made by python tools/lock.py for Python {PYTHON}: do not edit by hand."]
    for name, version in sorted(found.items()):
        lines.append(" \\\n    ".join([f"{name}=={version}", *(f"--hash=sha256:{h}" for h in hashes(name, version))]))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{path.name}, {len(found)} packages: " + ", ".join(f"{n} {v}" for n, v in sorted(found.items())))


def problems(path=LOCK, needs=None):
    """What pyproject.toml needs that the file does not have, or has in a version that does not fit."""
    from packaging.requirements import Requirement
    text = path.read_text(encoding="utf-8")
    locked = dict(re.findall(r"^([a-z0-9-]+)==(\S+)", text, re.M))
    hashed = set(re.findall(r"^([a-z0-9-]+)==\S+ \\\n    --hash=sha256:", text, re.M))
    bad = [f"{name} has no hash" for name in sorted(set(locked) - hashed)]
    for need in map(Requirement, wanted() if needs is None else needs):
        version = locked.get(re.sub(r"[-_.]+", "-", need.name).lower())
        if version is None or version not in need.specifier:
            bad.append(f"{need} does not fit {version}")
    return bad


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit("\n".join(problems() + problems(APP_LOCK, BUILDER)) or None)
    write()
