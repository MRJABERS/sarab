"""Scan results as JSON lines, CSV or SARIF, for other tools. Log text always goes through reveal(),
so hidden and terminal characters are written as visible codes, never as themselves."""
import csv
import io
import json
import re
from pathlib import Path

from . import __version__
from .advice import ADVICE
from .checks import BY_ID, CHECKS, SEVERITIES
from .display import reveal

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SCORE = {"high": "8.0", "medium": "5.0", "low": "2.0"}        # GitHub code scanning reads this as the severity
_LINE = re.compile(r"^(?:line|row) (\d+)$")
_COLUMN = re.compile(r"^column (\d+)$")


def at_least(severity, threshold):
    """True if severity is threshold or worse. threshold "never" is never reached."""
    if threshold == "never":
        return False
    return SEVERITIES.index(severity) <= SEVERITIES.index(threshold)


def json_lines(results):
    out = []
    for name, report in results:
        for f in report.findings:
            out.append(json.dumps({"file": name, "check": f.check, "severity": f.severity, "title": BY_ID[f.check].title,
                                   "where": f.where, "field": f.field, "text": f.text, "real": reveal(f.text),
                                   "decoded": f.decoded, "technique": ADVICE[f.check].technique,
                                   "todo": ADVICE[f.check].todo}))
    return "\n".join(out) + ("\n" if out else "")


def csv_text(results):
    buffer = io.StringIO()
    w = csv.writer(buffer, lineterminator="\n")
    w.writerow(["file", "where", "field", "severity", "check", "title", "stored text, revealed", "was coded",
                "technique", "what to do"])
    for name, report in results:
        for f in report.findings:
            row = [name, f.where, f.field, f.severity, f.check, BY_ID[f.check].title, reveal(f.text),
                   "yes" if f.decoded else "no", ADVICE[f.check].technique, ADVICE[f.check].todo]
            w.writerow(["'" + v if v[:1] in ("=", "+", "-", "@") else v for v in map(reveal, row)])  # no spreadsheet formulas
    return buffer.getvalue()


def artifact(name):
    """A SARIF address: relative paths stay relative (GitHub needs that), others become file:/// addresses."""
    if name == "-":
        return "stdin"
    path = Path(name)
    return path.resolve().as_uri() if path.is_absolute() else name.replace("\\", "/")


def sarif(results, checks=CHECKS):
    rules = [{"id": c.id, "name": c.title.title().replace(" ", ""), "shortDescription": {"text": c.title},
              "fullDescription": {"text": c.why},
              "help": {"text": f"{c.why}\n\nWhat to do: {ADVICE[c.id].todo}\n\n{ADVICE[c.id].technique} {ADVICE[c.id].name}: {ADVICE[c.id].url}"},
              "helpUri": ADVICE[c.id].url,
              "defaultConfiguration": {"level": SARIF_LEVEL[c.severity]},
              "properties": {"security-severity": SCORE[c.severity], "tags": ["security", "unicode", "external/mitre/attack/" + ADVICE[c.id].technique]}}
             for c in checks]
    index = {c.id: i for i, c in enumerate(checks)}
    findings = []
    for name, report in results:
        for f, why in [(f, None) for f in report.findings] + report.allowed:
            location = {"physicalLocation": {"artifactLocation": {"uri": artifact(name)}},
                        "logicalLocations": [{"name": reveal(f"{f.where}, {f.field}")}]}
            m = _LINE.match(f.where)
            if m:
                location["physicalLocation"]["region"] = {"startLine": int(m[1])}
                column = _COLUMN.match(f.field)
                if column:
                    location["physicalLocation"]["region"]["startColumn"] = int(column[1])
            findings.append({"ruleId": f.check, "ruleIndex": index[f.check], "level": SARIF_LEVEL[f.severity],
                             "message": {"text": f"{BY_ID[f.check].title}: {reveal(f.text)}"},
                             "locations": [location],
                             "properties": {"decoded": f.decoded}})
            if why is not None:                         # shown as dismissed, with the team's reason
                findings[-1]["suppressions"] = [{"kind": "external", "justification": why}]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "Sarab", "version": __version__,
                                         "informationUri": "https://github.com/MRJABERS/sarab", "rules": rules}},
                     "columnKind": "unicodeCodePoints", "results": findings}]}
    return json.dumps(doc, indent=1) + "\n"
