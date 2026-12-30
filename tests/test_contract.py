"""Other programs read Sarab's JSON, CSV and SARIF, so these must not change by accident. tests/contracts holds every name
and type that a version wrote: 0.8.0, and one file for each output.SCHEMA_VERSION.

- Everything an older contract promises must still be there, with the same type and, in CSV, in the same place.
- What is written now must be exactly the contract of the current version. After adding a field, raise SCHEMA_VERSION and
  run: python -m tests.test_contract
"""
import contextlib
import csv
import io
import json
import sys
import unittest
from pathlib import Path

from sarab import output
from sarab.__main__ import main
from sarab.readers import read
from sarab.scan import scan

ROOT = Path(__file__).resolve().parent.parent
CONTRACTS = Path(__file__).with_name("contracts")
TYPES = {str: "string", bool: "boolean", int: "integer", float: "number", list: "array", dict: "object"}
EVENT = {"EventID": "1", "UtcTime": "2026-12-30 08:00:00", "Image": "C:\\x\\invoice\u202efdp.exe", "User": "a", "Computer": "pc",
         "Hashes": "MD5=0123456789ABCDEF0123456789ABCDEF", "CommandLine": "mimi%E2%80%8Bkatz", "ParentImage": "C:\\winword.exe"}


def results():
    """One result with everything that an output can hold."""
    report = scan(read(io.BytesIO((json.dumps(EVENT) + "\n").encode()), "a.jsonl"))
    report.allowed, report.problem = [(report.findings[0], "known")], "cut"
    return [("a.jsonl", report)]


def shape(value, path="$", out=None):
    """{path: the types seen there}"""
    out = {} if out is None else out
    out.setdefault(path, set()).add(TYPES[type(value)])
    for name, inner in value.items() if isinstance(value, dict) else ():
        shape(inner, f"{path}.{name}", out)
    for inner in value if isinstance(value, list) else ():
        shape(inner, path + "[]", out)
    return out


def written():
    found, lines = results(), {}
    for line in output.json_lines(found).splitlines():
        shape(json.loads(line), "$", lines)
    return {"csv": next(csv.reader(io.StringIO(output.csv_text(found)))),
            "json": {k: sorted(v) for k, v in lines.items()},
            "sarif": {k: sorted(v) for k, v in shape(json.loads(output.sarif(found))).items()}}


def check(schema, value, path="$"):
    """The few rules of JSON Schema that docs/finding.schema.json uses. Gives the problems."""
    if "enum" in schema and value not in schema["enum"]:
        yield f"{path}: {value!r} is not one of {schema['enum']}"
    if TYPES[type(value)] != schema.get("type", TYPES[type(value)]):
        yield f"{path}: not a {schema['type']}"
    if isinstance(value, dict):
        for name in schema.get("required", ()):
            if name not in value:
                yield f"{path}: {name} is missing"
        for name, inner in value.items():
            if name in schema.get("properties", {}):
                yield from check(schema["properties"][name], inner, f"{path}.{name}")
            elif "properties" in schema:
                yield f"{path}.{name} is not described"
    if isinstance(value, list):
        for inner in value:
            yield from check(schema.get("items", {}), inner, path + "[]")


class ContractTests(unittest.TestCase):
    def test_nothing_that_was_promised_is_gone(self):
        now, files = written(), sorted(CONTRACTS.glob("output-*.json"))
        self.assertGreaterEqual(len(files), 2)
        for path in files:
            old = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(path.name):
                self.assertEqual(now["csv"][:len(old["csv"])], old["csv"])
                for kind in ("json", "sarif"):
                    self.assertEqual({k: now[kind].get(k) for k in old[kind]}, old[kind])

    def test_the_current_contract_is_complete(self):
        path = CONTRACTS / f"output-{output.SCHEMA_VERSION}.json"
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), written())

    def test_every_output_says_its_version(self):
        found = results()
        self.assertEqual({json.loads(line)["schema_version"] for line in output.json_lines(found).splitlines()},
                         {output.SCHEMA_VERSION})
        self.assertEqual({row["schema_version"] for row in csv.DictReader(io.StringIO(output.csv_text(found)))},
                         {output.SCHEMA_VERSION})
        driver = json.loads(output.sarif(found))["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["properties"]["schema_version"], output.SCHEMA_VERSION)

    def test_the_schema_for_other_programs_fits(self):
        schema = json.loads((ROOT / "docs" / "finding.schema.json").read_text(encoding="utf-8"))
        lines = [json.loads(line) for line in output.json_lines(results()).splitlines()]
        self.assertEqual([p for line in lines for p in check(schema, line)], [])
        self.assertEqual(set(schema["properties"]), set(lines[0]))
        self.assertTrue(list(check(schema, {**lines[0], "score": "80"})))
        self.assertTrue(list(check(schema, {k: v for k, v in lines[0].items() if k != "check"})))

    def test_exit_codes(self):
        """0: nothing serious enough, 1: found something, 2: could not do it."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            good, bad = Path(tmp, "good.log"), Path(tmp, "bad.log")
            good.write_text("hello\n", encoding="utf-8")
            bad.write_text("invoice\u202efdp.exe\n", encoding="utf-8")
            for args, code in ((["scan", str(good), "--fail-on", "low"], 0), (["scan", str(bad)], 0),
                               (["scan", str(bad), "--fail-on", "high"], 1), (["scan", str(bad), "--fail-on", "never"], 0),
                               (["scan", str(Path(tmp, "none.log"))], 2), (["code", str(good)], 0)):
                with self.subTest(args), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(args), code)


if __name__ == "__main__":
    target = CONTRACTS / f"output-{output.SCHEMA_VERSION}.json"
    target.write_text(json.dumps(written(), indent=1) + "\n", encoding="utf-8", newline="\n")
    sys.stdout.write(f"Wrote {target}\n")
