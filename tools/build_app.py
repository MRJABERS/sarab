"""
Builds the Windows app: dist/sarab-VERSION-windows.zip, which needs no Python and no installation.

    python -m pip install --require-hashes -r requirements-lock.txt -r tools/app/requirements-lock.txt
    python -m pip install --no-deps --no-build-isolation .
    python tools/build_app.py           build the program and the zip
    python tools/build_app.py --twice   build two times, and stop if the two are not the same, byte for byte
    python tools/build_app.py --pack    only make the zip and its SHA-256 again, after signing (docs/signing.md)

sarab.exe opens the app window. sarab-cli.exe is the same program for the command line.
A folder in a zip, not one big .exe: those unpack themselves on every start, which is slow and
makes antivirus programs suspicious.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from importlib.metadata import distributions
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import __version__  # noqa: E402

WORK, DIST = ROOT / "build" / "app", ROOT / "dist"
DATE = 1767225600                       # 1 January 2026: written into the programs in place of the time of the build
README = f"""Sarab {__version__}

Open the app:   double-click sarab.exe
Command line:   sarab-cli.exe scan C:\\path\\to\\log.evtx
                sarab-cli.exe --help

Windows may say "Windows protected your PC", because this free app is not signed yet.
Compare the zip with the SHA-256 on the release page first, then choose More info, Run anyway.

Your files stay on this computer. Source code and help: https://github.com/MRJABERS/sarab
Sarab is free software under the AGPL-3.0 licence, without any warranty. See the licenses folder.
"""
SPEC = """
a = Analysis([{start!r}], pathex=[{root!r}], datas=[({page!r}, "sarab"), ({looks!r}, "sarab"),
             ({rules!r}, "sarab/rules"), ({packs!r}, "sarab/packs")],
             hiddenimports=["evtx", "sarab.app", "sarab.watch"], excludes=["tkinter", "pip", "setuptools"])
pyz = PYZ(a.pure)
both = [EXE(pyz, a.scripts, [], exclude_binaries=True, name=name, console=console, icon={icon!r},
            version={version!r}, upx=False) for name, console in (("sarab", False), ("sarab-cli", True))]
COLLECT(*both, a.binaries, a.datas, name="sarab", upx=False)
"""
VERSION = """
VSVersionInfo(ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}), kids=[
  StringFileInfo([StringTable("040904B0", [
    StringStruct("FileDescription", "Sarab: finds misleading text in security logs"),
    StringStruct("ProductName", "Sarab"), StringStruct("CompanyName", "MRJABERS"),
    StringStruct("LegalCopyright", "AGPL-3.0"), StringStruct("FileVersion", "{text}"),
    StringStruct("ProductVersion", "{text}")])]),
  VarFileInfo([VarStruct("Translation", [1033, 1200])])])
"""


def licences(folder):
    """The licence texts of Sarab and of everything packed with it."""
    folder.mkdir()
    for name in ("LICENSE", "NOTICE"):
        shutil.copy(ROOT / name, folder / f"sarab-{name}.txt")
    python = Path(sys.base_prefix) / "LICENSE.txt"
    if python.exists():
        shutil.copy(python, folder / "python-LICENSE.txt")
    for d in distributions():
        for f in d.files or []:
            if ".dist-info" in str(f) and any(w in f.name.upper() for w in ("LICENSE", "COPYING", "NOTICE")):
                source = Path(d.locate_file(f))
                if source.is_file():
                    shutil.copy(source, folder / f"{d.name}-{f.name}{'' if f.suffix else '.txt'}")


def program():
    """dist/sarab: the two programs and what they need. The same input gives the same files."""
    WORK.mkdir(parents=True, exist_ok=True)
    numbers = tuple([*map(int, __version__.split(".")), 0, 0, 0][:4])
    (WORK / "version.txt").write_text(VERSION.format(numbers=numbers, text=__version__), encoding="utf-8")
    package = ROOT / "sarab"
    (WORK / "sarab.spec").write_text(SPEC.format(
        start=str(ROOT / "tools/app/start.py"), root=str(ROOT), page=str(package / "page.html"),
        looks=str(package / "lookalikes.json"), rules=str(package / "rules"), packs=str(package / "packs"),
        icon=str(ROOT / "tools/app/sarab.ico"), version=str(WORK / "version.txt")), encoding="utf-8")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--log-level", "WARN", "--distpath", str(DIST),
                    "--clean", "--workpath", str(WORK / "work"), str(WORK / "sarab.spec")], check=True,
                   env={**os.environ, "SOURCE_DATE_EPOCH": str(DATE), "PYTHONHASHSEED": "0"})
    app = DIST / "sarab"
    (app / "README.txt").write_text(README, encoding="utf-8", newline="\r\n")
    licences(app / "licenses")


def pack():
    """The zip and its SHA-256. Always the same order and dates, so only the content decides."""
    made = DIST / f"sarab-{__version__}-windows.zip"
    names = sorted((p.relative_to(DIST).as_posix(), p) for p in (DIST / "sarab").rglob("*") if p.is_file())
    with zipfile.ZipFile(made, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, path in names:
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type, entry.create_system, entry.external_attr = zipfile.ZIP_DEFLATED, 0, 0
            z.writestr(entry, path.read_bytes())
    digest = hashlib.sha256(made.read_bytes()).hexdigest()
    made.with_name(made.name + ".sha256").write_text(f"{digest}  {made.name}\n", encoding="utf-8", newline="\n")
    print(f"{made} ({made.stat().st_size / 1e6:.1f} MB)\nSHA-256 {digest}")
    return digest


def contents():
    return {p.relative_to(DIST).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (DIST / "sarab").rglob("*") if p.is_file()}


def main():
    if "--pack" in sys.argv:
        pack()
        return 0
    program()
    first, before = pack(), contents()
    if "--twice" in sys.argv:
        program()
        if pack() != first:
            now = contents()
            print("NOT THE SAME:", *sorted(n for n in before.keys() | now.keys() if before.get(n) != now.get(n)))
            return 1
        print("Built twice: the same, byte for byte.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
