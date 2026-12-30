"""
Writes the list of everything inside the Windows app (an SBOM, in the CycloneDX 1.6 format), so a company can check it
for known weaknesses without opening the app: dist/sarab-VERSION-windows.cdx.json

    python tools/sbom.py               in the same Python that built the app
    python tools/sbom.py --validate    checks that file with the official schema. This needs the package
                                       cyclonedx-python-lib[json-validation], in another Python than the one that
                                       builds the app, or its licences end up in the app

It stops if a package is not exactly the one in the lock files. The same input gives the same file, byte for byte.
"""
import hashlib
import json
import platform
import re
import sys
import uuid
from importlib.metadata import distribution, version
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import __version__  # noqa: E402

HOME = "https://github.com/MRJABERS/sarab"
LOCKS = (ROOT / "requirements-lock.txt", ROOT / "tools" / "app" / "requirements-lock.txt")


def plain(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def locked():
    text = "".join(path.read_text(encoding="utf-8") for path in LOCKS)
    return dict(re.findall(r"^([a-z0-9-]+)==(\S+)", text, re.M))


def needs(name):
    """The packages that a package needs on this computer."""
    from packaging.requirements import Requirement
    found = map(Requirement, distribution(name).requires or [])
    return sorted({plain(r.name) for r in found if r.marker is None or r.marker.evaluate({"extra": ""})})


def tree(name):
    """{package: what it needs}, for a package and everything below it."""
    out, todo = {}, [name]
    while todo:
        one = todo.pop()
        if one not in out:
            out[one] = needs(one)
            todo += out[one]
    return out


def licence(name):
    """As the package says it: a licence code, or free text. Long texts are left out."""
    meta = distribution(name).metadata
    if meta.get("License-Expression"):
        return [{"expression": meta["License-Expression"]}]
    kinds = [c.split(" :: ")[-1] for c in meta.get_all("Classifier", []) if c.startswith("License :: ")]
    said = meta.get("License") or ""
    names = [said] if said and len(said) < 80 and "\n" not in said else kinds
    return [{"license": {"name": n}} for n in names]


def component(name, number):
    ref = f"pkg:pypi/{name}@{number}"
    return {"type": "library", "bom-ref": ref, "name": name, "version": number, "purl": ref,
            **({"licenses": found} if (found := licence(name)) else {})}


def build(builder="pyinstaller"):
    packages = tree("sarab")
    del packages["sarab"]
    # PyInstaller puts its small starting program into each .exe
    names, lock = sorted({*packages, builder}), locked()
    wrong = [f"{n} {version(n)} is not the locked {lock.get(n)}" for n in names if version(n) != lock.get(n)]
    if wrong:
        sys.exit("\n".join(wrong))
    refs = {n: f"pkg:pypi/{n}@{version(n)}" for n in names}
    me, python = f"pkg:github/MRJABERS/sarab@v{__version__}", platform.python_version()
    runtime = f"pkg:generic/python@{python}"
    parts = [component(n, version(n)) for n in names]
    parts.append({"type": "platform", "bom-ref": runtime, "name": "python", "version": python, "purl": runtime,
                  "cpe": f"cpe:2.3:a:python:python:{python}:*:*:*:*:*:*:*",
                  "licenses": [{"license": {"id": "PSF-2.0"}}]})
    below = [{"ref": me, "dependsOn": sorted([runtime, refs[builder], *(refs[n] for n in needs("sarab"))])}]
    below += [{"ref": refs[n], "dependsOn": [refs[d] for d in packages[n]]} for n in names if packages.get(n)]
    doc = {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
           "version": 1,
           "metadata": {"component": {"type": "application", "bom-ref": me, "name": "sarab", "version": __version__,
                                      "purl": me, "licenses": [{"expression": "AGPL-3.0-only"}],
                                      "externalReferences": [{"type": "vcs", "url": HOME}]}},
           "components": parts, "dependencies": below}
    # Two lists with the same content get the same number, and other content gets another one.
    number = uuid.uuid5(uuid.NAMESPACE_URL, HOME + hashlib.sha256(json.dumps(doc).encode()).hexdigest())
    return {**doc, "serialNumber": f"urn:uuid:{number}"}


def validate(text):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    problem = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if problem:
        sys.exit(f"Not valid CycloneDX 1.6: {problem}")


def main():
    folder = ROOT / "dist"
    path = folder / f"sarab-{__version__}-windows.cdx.json"
    if "--validate" in sys.argv:
        validate(path.read_text(encoding="utf-8"))
        print("valid CycloneDX 1.6")
        return
    text = json.dumps(build(), indent=1) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")
    sums = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in sorted(folder.glob(f"sarab-{__version__}-windows.*")) if p.suffix in (".zip", ".json")]
    (folder / "SHA256SUMS").write_text("".join(sums), encoding="utf-8", newline="\n")
    print(f"{path}\n{''.join(sums)}", end="")


if __name__ == "__main__":
    main()
