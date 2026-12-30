"""
Builds the Windows app: dist/sarab-VERSION-windows.zip, which needs no Python and no installation.

    python -m pip install --require-hashes -r requirements-lock.txt -r tools/app/requirements-lock.txt
    python -m pip install --no-deps --no-build-isolation .
    python tools/build_app.py

sarab.exe opens the app window. sarab-cli.exe is the same program for the command line.
A folder in a zip, not one big .exe: those unpack themselves on every start, which is slow and
makes antivirus programs suspicious.
"""
import hashlib
import shutil
import subprocess
import sys
from importlib.metadata import distributions
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import __version__  # noqa: E402

WORK, DIST = ROOT / "build" / "app", ROOT / "dist"
README = f"""Sarab {__version__}

Open the app:   double-click sarab.exe
Command line:   sarab-cli.exe scan C:\\path\\to\\log.evtx
                sarab-cli.exe --help

Windows may say "Windows protected your PC", because this free app is not signed with a paid certificate.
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


def build():
    WORK.mkdir(parents=True, exist_ok=True)
    numbers = tuple([*map(int, __version__.split(".")), 0, 0, 0][:4])
    (WORK / "version.txt").write_text(VERSION.format(numbers=numbers, text=__version__), encoding="utf-8")
    package = ROOT / "sarab"
    (WORK / "sarab.spec").write_text(SPEC.format(
        start=str(ROOT / "tools/app/start.py"), root=str(ROOT), page=str(package / "page.html"),
        looks=str(package / "lookalikes.json"), rules=str(package / "rules"), packs=str(package / "packs"),
        icon=str(ROOT / "tools/app/sarab.ico"), version=str(WORK / "version.txt")), encoding="utf-8")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--log-level", "WARN", "--distpath", str(DIST),
                    "--workpath", str(WORK / "work"), str(WORK / "sarab.spec")], check=True)
    app = DIST / "sarab"
    (app / "README.txt").write_text(README, encoding="utf-8", newline="\r\n")
    licences(app / "licenses")
    made = Path(shutil.make_archive(str(DIST / f"sarab-{__version__}-windows"), "zip", DIST, "sarab"))
    digest = hashlib.sha256(made.read_bytes()).hexdigest()
    made.with_name(made.name + ".sha256").write_text(f"{digest}  {made.name}\n", encoding="utf-8", newline="\n")
    print(f"{made} ({made.stat().st_size / 1e6:.1f} MB)\nSHA-256 {digest}")


if __name__ == "__main__":
    build()
