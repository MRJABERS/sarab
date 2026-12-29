"""Runs every check on every field of a log and collects what it finds."""
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

from .advice import ADVICE
from .checks import BY_ID, CHECKS, PLAIN
from .display import on_screen, pieces, reveal, specials

CONTEXT = 120                   # characters shown on each side of a finding
_AUDIT_HEX = re.compile(r"\b(?:proctitle|name|exe|comm|cwd|cmd|a\d+)=((?:[0-9A-F]{2}){4,})\b")
_ESCAPED = re.compile(r"\\u([0-9a-fA-F]{4})")


@dataclass
class Finding:
    check: str
    severity: str
    where: str
    field: str
    text: str                   # the part of the stored text around the finding
    decoded: bool               # True if it was hidden behind URL, audit or \\u coding

    def as_dict(self):
        return {**self.__dict__, "screen": on_screen(self.text), "pieces": pieces(self.text),
                "characters": specials(self.text), "real": reveal(self.text)}


@dataclass
class Report:
    records: int = 0
    findings: list = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)    # every finding, even past the limit
    checks: Counter = field(default_factory=Counter)
    allowed: list = field(default_factory=list)          # (finding, reason), up to the limit
    allowed_count: int = 0

    @property
    def total(self):
        return sum(self.counts.values())


def decodings(text):
    """Other forms of the same text: logs often store special characters in coded form."""
    if "%" in text:
        plain = unquote(text)
        if plain != text:
            yield plain
    if "=" in text:
        for m in _AUDIT_HEX.finditer(text):             # Linux auditd writes unusual text as hex
            try:
                yield bytes.fromhex(m[1]).decode("utf-8").replace("\x00", " ")
            except ValueError:
                pass
    if "\\u" in text:
        plain = _ESCAPED.sub(lambda m: chr(int(m[1], 16)) if not 0xD800 <= int(m[1], 16) <= 0xDFFF else m[0], text)
        if plain != text:
            yield plain


def _around(text, m):
    a, b = max(0, m.start() - CONTEXT), min(len(text), m.end() + CONTEXT)
    return ("…" if a else "") + text[a:b] + ("…" if b < len(text) else "")


def _plain(text):
    """Ordinary English text with no long gaps: nothing for the checks to find."""
    return text.isascii() and text.isprintable() and " " * 10 not in text


def check_text(text):
    """[(check, text around it, decoded?)] for one piece of text, at most one of each check."""
    out, seen = [], set()
    if _plain(text) and "%" not in text and "=" not in text and "\\u" not in text:
        if not PLAIN:
            return out
        versions = [(False, text)]                      # nothing coded: only the plain-text checks can match
    else:
        versions = [(False, text), *((True, d) for d in decodings(text))]
    for decoded, version in versions:
        for c in PLAIN if _plain(version) else CHECKS:
            if c.id in seen:
                continue
            m = c.find(version)
            if m:
                seen.add(c.id)
                out.append((c, _around(version, m) + getattr(m, "note", ""), decoded))
    if seen & {"direction-in-program", "override", "hidden-in-word"}:       # the general one adds nothing
        out = [x for x in out if x[0].id != "direction-without-arabic"]
    if "direction-in-program" in seen:                  # same character, already explained better
        out = [x for x in out if x[0].id != "override"]
    return out


def scan(records, limit=2000, allow=None, file=""):
    """records: (where, {field: text}) pairs. Keeps the first `limit` findings, counts them all.
    allow(finding, file) gives a reason to leave a finding out, or None (see allow.py)."""
    report = Report()
    for where, fields in records:
        report.records += 1
        for name, value in fields.items():
            for label, text in ((name, value), ("field name", name)):
                for c, around, decoded in check_text(text):
                    finding = Finding(c.id, c.severity, where, label, around, decoded)
                    why = allow(finding, file) if allow else None
                    if why is not None:
                        report.allowed_count += 1
                        if len(report.allowed) < limit:
                            report.allowed.append((finding, why))
                        continue
                    report.counts[c.severity] += 1
                    report.checks[c.id] += 1
                    if len(report.findings) < limit:
                        report.findings.append(finding)
    return report


def describe(finding):
    """Plain text for the terminal. Everything from the log goes through reveal() first."""
    c = BY_ID[finding.check]
    return (f"[{finding.severity.upper()}] {c.title}\n    where:  {reveal(finding.where)}, {reveal(finding.field)}"
            f"{' (was stored in coded form)' if finding.decoded else ''}\n    stored: {reveal(finding.text)}\n"
            f"    why:    {c.why}\n    do:     {ADVICE[c.id].todo}\n"
            f"    ATT&CK: {ADVICE[c.id].technique} {ADVICE[c.id].name}")
