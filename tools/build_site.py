"""
Builds the page people can try without installing anything: Sarab running inside the browser.

    python tools/build_site.py          writes build/site, ready for GitHub Pages
    python -m http.server --directory build/site

Python for the browser (Pyodide) is downloaded once from its GitHub releases, checked against the SHA-256
below, and served from the same site, so the page never talks to anyone else.
"""
import hashlib
import io
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT, CACHE = ROOT / "build" / "site", ROOT / "build" / "cache"
PYODIDE = "314.0.8"
SHA256 = "ff3e5f9d9bc8e98ff30b99515535fc24d375994f47a978c61975d653e162ca37"
URL = f"https://github.com/pyodide/pyodide/releases/download/{PYODIDE}/pyodide-core-{PYODIDE}.tar.bz2"
NEEDED = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
MODULES = ("__init__", "advice", "checks", "decode", "disguise", "display", "domains", "event", "hashes",
           "readers", "scan", "score", "triage", "tricks", "view", "virustotal")
POLICY = ("default-src 'none'; style-src {style}; script-src 'self' blob: {script} 'wasm-unsafe-eval'; "
          "worker-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none'")
FOOTER = """<footer class="soft"><p><a href="https://github.com/MRJABERS/sarab">github.com/MRJABERS/sarab</a> ·
<a href="https://github.com/MRJABERS/sarab/releases/latest">Windows app</a> · <a href="LICENSE.txt">AGPL-3.0</a> ·
<a href="NOTICE.txt">Notices</a> · {version}</p></footer>"""


def pyodide():
    path = CACHE / URL.rsplit("/", 1)[1]
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(URL, timeout=60) as answer:  # noqa: S310  (a fixed https address)
            data = answer.read()
        path.write_bytes(data)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        path.unlink()
        sys.exit("The Pyodide download does not match its SHA-256. Nothing was built.")
    return data


def page():
    sys.path.insert(0, str(ROOT))
    from sarab import __version__
    from sarab.csp import hashes
    html = (ROOT / "sarab" / "page.html").read_text(encoding="utf-8")
    script = (ROOT / "site" / "site.js").read_text(encoding="utf-8")
    for old, new in (("<meta charset=\"utf-8\">",
                      '<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="POLICY">\n'
                      '<meta name="referrer" content="no-referrer">\n<meta name="description" content="Finds hidden '
                      'characters, reversed names and lookalike letters in security logs. Runs in your browser.">'),
                     ("<!--SITE-->", f"<script>\n{script}</script>"),
                     ("<!--FOOTER-->", FOOTER.format(version=__version__))):
        if html.count(old) != 1:
            sys.exit(f"page.html changed: {old} should be there once")
        html = html.replace(old, new)
    # Only the style and scripts that are in the page now may run, by hash.
    policy = POLICY.format(style=hashes(html, "style"), script=hashes(html, "script"))
    return html.replace('content="POLICY"', f'content="{policy}"')


def build():
    archive = pyodide()
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "pyodide").mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for name in NEEDED:
            (OUT / "pyodide" / name).write_bytes(tar.extractfile(f"pyodide/{name}").read())
    with zipfile.ZipFile(OUT / "sarab.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for name in MODULES:
            z.write(ROOT / "sarab" / f"{name}.py", f"sarab/{name}.py")
        z.write(ROOT / "sarab" / "lookalikes.json", "sarab/lookalikes.json")
        for name in ("browser.py", "bidi.py"):
            z.write(ROOT / "site" / name, name)
    (OUT / "index.html").write_text(page(), encoding="utf-8", newline="\n")
    for name in ("LICENSE", "NOTICE"):
        shutil.copy(ROOT / name, OUT / f"{name}.txt")
    with (OUT / "NOTICE.txt").open("a", encoding="utf-8", newline="\n") as f:
        f.write(f"""
This page also contains, unchanged:
  pyodide/  Pyodide {PYODIDE}, Mozilla Public License 2.0, source: https://github.com/pyodide/pyodide
            with CPython, PSF License 2.0, source: https://github.com/python/cpython
""")
    (OUT / ".nojekyll").touch()
    print(f"{OUT}: {sum(p.stat().st_size for p in OUT.rglob('*') if p.is_file()) / 1e6:.1f} MB")


if __name__ == "__main__":
    build()
