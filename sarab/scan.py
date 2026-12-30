"""Runs every check on every field of a log and collects what it finds."""
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

from . import virustotal
from .advice import ADVICE
from .checks import BY_ID, CHECKS, ENGLISH, PLAIN
from .display import on_screen, pieces, reveal, specials
from .event import about
from .hashes import files, shown, whose
from .readers import ReadError

CONTEXT = 120                   # characters shown on each side of a finding
_AUDIT_HEX = re.compile(r"\b(?:proctitle|name|exe|comm|cwd|cmd|a\d+)=((?:[0-9A-F]{2}){4,})\b")
_AUDIT_ARG = re.compile(r"\ba\d+=(?:\"([^\"]*)\"|([0-9A-F]{2,})(?=\s|$))")
_ESCAPED = re.compile(r"\\u([0-9a-fA-F]{4})")
_ENTITY = re.compile(r"&#(?:x([0-9a-fA-F]{2,6})|([0-9]{2,7}));")
MAX_LAYERS = 3                  # text can be coded more than once: %25E2 is %E2 coded again
_BYTES = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")


@dataclass
class Finding:
    check: str
    severity: str
    where: str
    field: str
    text: str                   # the part of the stored text around the finding
    decoded: bool               # True if it was hidden behind URL, audit, \\u or \\x coding
    files: list = field(default_factory=list)   # the hashed files of this record (see hashes.py)
    event: dict = field(default_factory=dict)   # who, where and when (see event.py)

    def as_dict(self):
        return {**self.__dict__, "files": shown(self.files), "screen": on_screen(self.text),
                "pieces": pieces(self.text), "characters": specials(self.text), "real": reveal(self.text)}


@dataclass
class Report:
    records: int = 0
    findings: list = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)    # every finding, even past the limit
    checks: Counter = field(default_factory=Counter)
    allowed: list = field(default_factory=list)          # (finding, reason), up to the limit
    allowed_count: int = 0
    problem: str = ""        # why the file was not read to the end, if it was not

    @property
    def total(self):
        return sum(self.counts.values())


def _audit_value(quoted, coded):
    value = quoted
    if value is None:
        try:
            value = bytes.fromhex(coded).decode("utf-8")
        except ValueError:                              # an ordinary number, or not text
            value = coded
    return f'"{value}"' if " " in value else value      # so one name with a space is not read as two


def _from_bytes(m):
    try:
        return bytes.fromhex(m[0].replace("\\x", "")).decode("utf-8")
    except ValueError:
        return m[0]


def _from_entity(m):
    code = int(m[1], 16) if m[1] else int(m[2])
    return chr(code) if code < 0x110000 and not 0xD800 <= code <= 0xDFFF else m[0]


def decodings(text):
    """Other forms of the same text: logs often store special characters in coded form, sometimes twice."""
    seen, layer = {text}, [text]
    for _ in range(MAX_LAYERS):
        new = []
        for version in layer:
            for plain in _decode_once(version):
                if plain not in seen:
                    seen.add(plain)
                    new.append(plain)
                    yield plain
        layer = [v for v in new if len(new) <= 20]      # a line made of many coded parts: one layer is enough


def _decode_once(text):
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
        if "type=EXECVE" in text:                       # and splits one command into a0= a1= a2=
            command = " ".join(_audit_value(*m.groups()) for m in _AUDIT_ARG.finditer(text))
            if command:
                yield command
    if "\\x" in text:                                   # Apache and nginx write other letters as \\xe2\\x80\\x8c
        plain = _BYTES.sub(_from_bytes, text)
        if plain != text:
            yield plain
    if "&#" in text:                                    # XML and HTML: &#x202E;
        plain = _ENTITY.sub(_from_entity, text)
        if plain != text:
            yield plain
    if "\\u" in text:
        plain = _ESCAPED.sub(lambda m: chr(int(m[1], 16)) if not 0xD800 <= int(m[1], 16) <= 0xDFFF else m[0], text)
        if plain != text:
            yield plain


def _around(text, m):
    a, b = max(0, m.start() - CONTEXT), min(len(text), m.end() + CONTEXT)
    return ("…" if a else "") + text[a:b] + ("…" if b < len(text) else "")


def _plain(text):
    """Ordinary English text with no long gaps: nothing for most checks to find. Tabs and line ends are
    ordinary too, but a carriage return on its own is not."""
    if not text.isascii() or " " * 10 in text:
        return False
    return text.isprintable() or text.replace("\r\n", "").replace("\n", "").replace("\t", "").isprintable()


def _checks_for(text):
    return PLAIN if _plain(text) else ENGLISH + PLAIN if text.isascii() else CHECKS


def check_text(text):
    """[(check, text around it, decoded?)] for one piece of text, at most one of each check."""
    out, seen, places = [], set(), {}
    if not ("%" in text or "=" in text or "\\u" in text or "\\x" in text or "&#" in text) and _plain(text):
        if not PLAIN:
            return out
        versions = [(False, text)]                      # nothing coded: only the plain-text checks can match
    else:
        versions = [(False, text), *((True, d) for d in decodings(text))]
    for decoded, version in versions:
        for c in _checks_for(version):
            if c.id in seen:
                continue
            m = c.find(version)
            if m:
                seen.add(c.id)
                places[c.id] = (decoded, m.start(), m.end())
                out.append((c, _around(version, m) + getattr(m, "note", ""), decoded))
    if seen & {"direction-in-program", "override", "hidden-in-word"}:       # the general one adds nothing
        out = [x for x in out if x[0].id != "direction-without-arabic"]
    if {"imitates-program", "hidden-in-word"} <= seen:  # one hidden character in one word: one finding
        (a, start, end), (b, hidden, _) = places["imitates-program"], places["hidden-in-word"]
        if a == b and start <= hidden < end:
            out = [x for x in out if x[0].id != "imitates-program"]
    if "invisible-tags" in seen:                        # the same characters, already explained better
        out = [x for x in out if x[0].id != "hidden-in-word"]
    if "direction-in-program" in seen:                  # same character, already explained better
        out = [x for x in out if x[0].id != "override"]
    return out


def _until_problem(records, report):
    """The records, up to a place that cannot be read. What was found before it is kept."""
    try:
        yield from records
    except ReadError as e:
        if not report.records:
            raise
        report.problem = str(e)


def scan(records, limit=2000, allow=None, file=""):
    """records: (where, {field: text}) pairs. Keeps the first `limit` findings, counts them all.
    allow(finding, file) gives a reason to leave a finding out, or None (see allow.py)."""
    report, known = Report(), {}                        # known: names and values repeat a lot, so check each once

    def check(text):
        if len(text) > 300:
            return check_text(text)
        if text not in known:
            if len(known) > 10_000:                     # a log can hold endless different values
                known.clear()
            known[text] = check_text(text)
        return known[text]

    for where, fields in _until_problem(records, report):
        report.records += 1
        for name, value in fields.items():
            for label, results in ((name, check(value)), ("field name", check(name))):
                for c, around, decoded in results:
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
                        finding.files, finding.event = files(fields, value, check), about(fields)
                        report.findings.append(finding)
    return report


def describe(finding):
    """Plain text for the terminal. Everything from the log goes through reveal() first."""
    c = BY_ID[finding.check]
    return (f"[{finding.severity.upper()}] {c.title}\n    where:  {reveal(finding.where)}, {reveal(finding.field)}"
            f"{' (was stored in coded form)' if finding.decoded else ''}\n    stored: {reveal(finding.text)}\n"
            f"    why:    {c.why}\n    do:     {ADVICE[c.id].todo}\n"
            f"    ATT&CK: {ADVICE[c.id].technique} {ADVICE[c.id].name}"
            + "".join(f"\n    hash:   {f['kind'].upper()} {f['hash']} ({whose(f)})\n            "
                      + (reveal(virustotal.describe(f["virustotal"])) + "\n            " if "virustotal" in f else "")
                      + f["link"] for f in shown(finding.files)))
