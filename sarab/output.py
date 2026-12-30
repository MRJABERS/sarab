"""Scan results as JSON lines, CSV or SARIF, for other tools. Log text always goes through reveal(),
so hidden and terminal characters are written as visible codes, never as themselves."""
import csv
import hashlib
import io
import json
import re
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .advice import ADVICE
from .allow import UNCHECKED
from .checks import BY_ID, CHECKS, SEVERITIES
from .display import reveal
from .hashes import shown, whose
from .scan import steps
from .score import SIGNALS, line
from .virustotal import describe as vt_line

# The names and the order of what json_lines(), csv_text() and sarif() write, described in docs/output.md. A new field
# at the end makes it 1.1. A field that is removed, renamed, moved or gets another type makes it 2.0.
SCHEMA_VERSION = "1.0"
COLUMNS = ("file", "where", "field", "severity", "check", "title", "stored text, revealed", "was coded", "technique",
           "what to do", "file hash", "hash belongs to", "VirusTotal", "score", "schema_version")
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
            out.append(json.dumps({"file": name, "check": f.check, "severity": f.severity,
                                   "title": BY_ID[f.check].title,
                                   "where": f.where, "field": f.field, "text": f.text, "real": reveal(f.text),
                                   "decoded": f.decoded, "technique": ADVICE[f.check].technique,
                                   "todo": ADVICE[f.check].todo, "files": shown(f.files), "event": f.event,
                                   "layers": [{"step": s["step"], "text": s["text"]} for s in steps(f)],
                                   "score": f.score, "signals": [SIGNALS[s][1] for s in f.signals],
                                   "schema_version": SCHEMA_VERSION}))
    return "\n".join(out) + ("\n" if out else "")


def csv_text(results):
    buffer = io.StringIO()
    w = csv.writer(buffer, lineterminator="\n")
    w.writerow(COLUMNS)
    for name, report in results:
        for f in report.findings:
            row = [name, f.where, f.field, f.severity, f.check, BY_ID[f.check].title, reveal(f.text),
                   "yes" if f.decoded else "no", ADVICE[f.check].technique, ADVICE[f.check].todo]
            first = shown(f.files)[:1]                  # the disguised file, if the log has its hash
            row += [first[0]["hash"], whose(first[0]), vt_line(first[0]["virustotal"])
                    if "virustotal" in first[0] else first[0]["link"]] if first else ["", "", ""]
            row += [str(f.score), SCHEMA_VERSION]
            # A leading = + - or @ would start a spreadsheet formula, so it gets a quote first.
            w.writerow(["'" + v if v[:1] in ("=", "+", "-", "@") else v for v in map(reveal, row)])
    return buffer.getvalue()


def _md(text):
    """Text of a check, which a team can write itself, as plain text inside Markdown."""
    return re.sub(r"([\\`*_\[\]<>#|~])", r"\\\1", text)


def artifact(name):
    """A SARIF address: relative paths stay relative (GitHub needs that), others become file:/// addresses."""
    if name == "-":
        return "stdin"
    path = Path(name)
    if path.is_absolute():
        return path.resolve().as_uri()
    # A space, a # or a hidden character in a name has to be a code, or the address is not valid. Linux allows any
    # bytes in a name, and Python keeps the ones that are not text as half characters.
    try:
        name = name.replace("\\", "/")
        while name.startswith("./"):                    # the same file, so it has to get the same address
            name = name[2:].lstrip("/")
        data = name.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        data = name.encode("utf-8", "replace")
    return quote(data)


def _fingerprint(seen, uri, finding):
    """The same finding gets the same fingerprint in every scan, also when lines were added above it. So the line is
    not part of it. A second finding with the same text in the same file gets the number 2, and so on."""
    field = "" if _COLUMN.match(finding.field) else finding.field
    key = json.dumps([finding.check, uri, field, reveal(finding.text)])
    seen[key] = seen.get(key, 0) + 1
    return hashlib.sha256(f"{key}:{seen[key]}".encode()).hexdigest()


def _suppression(why):
    """Accepted if a person gave the reason. An entry that --baseline wrote and nobody checked is still under review."""
    return {"kind": "external", "status": "underReview" if why.startswith(UNCHECKED) else "accepted",
            "justification": reveal(why)}


def sarif(results, checks=CHECKS, hide_allowed=False):
    """hide_allowed: leave allowed findings out. GitHub's page on SARIF does not name suppressions, so it may show
    them as open."""
    rules = [{"id": c.id, "name": c.title.title().replace(" ", ""), "shortDescription": {"text": c.title},
              "fullDescription": {"text": c.why},
              "help": {"text": f"{c.why}\n\nWhat to do: {ADVICE[c.id].todo}\n\n"
                               f"{ADVICE[c.id].technique} {ADVICE[c.id].name}: {ADVICE[c.id].url}",
                       "markdown": f"{_md(c.why)}\n\n**What to do:** {_md(ADVICE[c.id].todo)}\n\n"
                                   f"[{_md(ADVICE[c.id].technique)} {_md(ADVICE[c.id].name)}]"
                                   f"({quote(ADVICE[c.id].url, safe=':/.#?=&%')})"},
              "helpUri": ADVICE[c.id].url,
              "defaultConfiguration": {"level": SARIF_LEVEL[c.severity]},
              "properties": {"security-severity": SCORE[c.severity],
                             "tags": ["security", "unicode", "external/mitre/attack/" + ADVICE[c.id].technique]}}
             for c in checks]
    index = {c.id: i for i, c in enumerate(checks)}
    findings, seen, problems = [], {}, []
    for name, report in results:
        if report.problem:                              # the file was not read to its end
            problems.append({"level": "error", "message": {"text": reveal(f"{name}: {report.problem}")}})
        for f, why in [(f, None) for f in report.findings] + ([] if hide_allowed else report.allowed):
            location = {"physicalLocation": {"artifactLocation": {"uri": artifact(name)}},
                        "logicalLocations": [{"name": reveal(f"{f.where}, {f.field}")}]}
            m = _LINE.match(f.where)
            if m:
                location["physicalLocation"]["region"] = {"startLine": int(m[1])}
                column = _COLUMN.match(f.field)
                if column:
                    location["physicalLocation"]["region"]["startColumn"] = int(column[1])
            elif f.where == "file name":                # GitHub needs a line, and a name has none
                location["physicalLocation"]["region"] = {"startLine": 1}
            findings.append({"ruleId": f.check, "ruleIndex": index[f.check], "level": SARIF_LEVEL[f.severity],
                             "message": {"text": f"{BY_ID[f.check].title}: {reveal(f.text)}"},
                             "locations": [location], "rank": float(f.score),
                             "partialFingerprints": {"sarabFinding/v1": _fingerprint(seen, artifact(name), f)},
                             "properties": {"decoded": f.decoded, **({"files": shown(f.files)} if f.files else {})}})
            if why is not None:                         # shown as dismissed, with the team's reason
                findings[-1]["suppressions"] = [_suppression(why)]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "Sarab", "version": __version__,
                                         "informationUri": "https://github.com/MRJABERS/sarab", "rules": rules,
                                         "properties": {"schema_version": SCHEMA_VERSION}}},
                     "invocations": [{"executionSuccessful": not problems,
                                      **({"toolExecutionNotifications": problems} if problems else {})}],
                     "columnKind": "unicodeCodePoints", "results": findings}]}
    return json.dumps(doc, indent=1) + "\n"


def cef_lines(results):
    """One CEF line per finding, for SIEMs that read Common Event Format (ArcSight, QRadar and others)."""
    from .watch import cef
    return "".join(cef(name, f) + "\n" for name, report in results for f in report.findings)


def html_report(results, title="Sarab scan", checked=None):
    """One self-contained page for people: no scripts, nothing loaded from the internet.
    Everything from the log is escaped, and special characters are spelled out."""
    from html import escape

    from .report import CSS, compare, policy, true_order

    def way(finding):
        """From the stored codes to the text above, one line for each step."""
        return "".join(f'<p class="soft">{escape(s["step"])}: <code dir="ltr">{escape(s["text"])}</code></p>'
                       for s in steps(finding)[:-1])

    def hashes(finding):
        return "".join(
            f'<p class="soft">{f["kind"].upper()} <span class="hash">{f["hash"]}</span><br>{escape(whose(f))}. '
            + (escape(reveal(vt_line(f["virustotal"]))) + " " if "virustotal" in f else "")
            + f'<a href="{f["link"]}" rel="noreferrer">See it on VirusTotal</a></p>' for f in shown(finding.files))

    totals = {s: sum(r.counts[s] for _, r in results) for s in SEVERITIES}
    allowed = sum(r.allowed_count for _, r in results)
    checked = checked if checked is not None else f"{sum(r.records for _, r in results)} records"
    groups = {}
    for name, report in results:
        for f in report.findings:
            groups.setdefault(f.check, []).append((name, f))
    worst = {c: min((f.severity for _, f in found), key=SEVERITIES.index) for c, found in groups.items()}
    order = sorted(groups, key=lambda c: (SEVERITIES.index(worst[c]), -len(groups[c])))
    parts = []
    for check in order:
        c, a = BY_ID[check], ADVICE[check]
        rows = "".join(
            f'<span>{escape(reveal(name)) + ", " if len(results) > 1 else ""}{escape(reveal(f.where))}, '
            f'{escape(reveal(f.field))}</span>'
            f'<div><code dir="ltr">{true_order(f.text)}</code>{way(f)}'
            f'<p class="soft">{escape(line(f))}</p>'
            f'{compare(f.text)}{hashes(f)}</div>' for name, f in groups[check][:50])
        more = len(groups[check]) - 50
        parts.append(
            f'<section><span class="sev {worst[check]}">{worst[check]}</span> '
            f'<span class="soft">{len(groups[check])} found'
            f'</span><h2>{escape(c.title)}</h2><p>{escape(c.why)}</p>'
            f'<p><b>What to do:</b> {escape(a.todo)}</p>'
            f'<p class="soft"><a href="{escape(a.url)}">{escape(a.technique)} {escape(a.name)}</a></p>'
            f'<div class="row">{rows}</div>'
            + (f'<p class="soft">and {more} more, see the JSON or CSV output for all of them</p>' if more > 0 else "")
            + "</section>")
    summary = ", ".join(f"{totals[s]} {s}" for s in SEVERITIES if totals[s]) or "nothing suspicious"
    files = ", ".join(escape(reveal(name)) for name, _ in results) or "no files with findings"
    note = f" {allowed} more were allowed by your allow file." if allowed else ""
    extra = (".sev{font-weight:700;text-transform:uppercase;font-size:13px}.high{color:var(--bad)}"
             ".medium{color:var(--mark)}.low{color:var(--soft)}a{color:inherit}"
             ".hash{font-family:Consolas,monospace;overflow-wrap:anywhere}"
             ".row{grid-template-columns:minmax(120px,260px) minmax(0,1fr)}.row>*{min-width:0;overflow-wrap:anywhere}"
             "@media(max-width:700px){.row{grid-template-columns:minmax(0,1fr)}}")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{policy(CSS + extra)}
<title>{escape(title)}</title><style>{CSS}{extra}</style></head><body><main>
<h1>{escape(title)}</h1>
<p class="soft">Made by Sarab {__version__}. Files: {files}</p>
<section><h2>{summary}</h2><p>{checked} checked.{note}</p>
<p class="soft">Each finding shows the stored text in its real order, with hidden characters spelled out
like [U+202E].</p></section>
{"".join(parts)}
</main></body></html>
"""
