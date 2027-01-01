"""Runs every check on every field of a log and collects what it finds."""
import re
from collections import Counter
from dataclasses import dataclass, field

from .advice import ADVICE
from .checks import BY_ID, ENGLISH, PLAIN, for_rare, has_rtl
from .decode import NAMES_AR, around, coded, decodings, history, stored_place
from .display import moved, on_screen, pieces, rare, reveal, specials
from .hashes import files, shown, whose
from .readers import ReadError
from .score import SIGNALS, line, rate
from .triage import ids, record_key, triage, word


def steps(finding):
    """How the stored text became the text of the finding, ready to show."""
    return [{"step": name, "step_ar": NAMES_AR[name], "text": reveal(text)} for name, text in finding.layers]


@dataclass
class Finding:
    check: str
    severity: str
    where: str
    field: str
    text: str                   # the part of the stored text around the finding
    decoded: bool               # True if it was hidden behind URL, audit, \\u or another code
    files: list = field(default_factory=list)   # the hashed files of this record (see hashes.py)
    event: dict = field(default_factory=dict)   # who, where and when (see event.py)
    layers: list = field(default_factory=list)  # if decoded: [(step, text)] from stored to decoded (see decode.py)
    score: int = 0              # how sure it is, 0 to 100, and why (see score.py)
    signals: list = field(default_factory=list)
    raised: bool = False        # True if other signs in the record made it more serious
    record: str = ""            # the same for everything found in one record, in every scan (see triage.py)
    word: str = ""              # the stored word with the trick, to search for it

    def as_dict(self):
        own = {k: v for k, v in self.__dict__.items() if k not in ("record", "word")}
        return {**own, **triage(self), "layers": steps(self),
                "signals": [{"text": SIGNALS[s][1], "text_ar": SIGNALS[s][2]} for s in self.signals],
                "files": shown(self.files), "screen": on_screen(self.text), "moved": moved(self.text),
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
    flagged_records: int = 0  # one per record, even when several fields match

    @property
    def total(self):
        return sum(self.counts.values())


def _plain(text):
    """Ordinary English text with no long gaps: nothing for most checks to find. Tabs and line ends are
    ordinary too, but a carriage return on its own is not."""
    if not text.isascii() or " " * 10 in text:
        return False
    return text.isprintable() or text.replace("\r\n", "").replace("\n", "").replace("\t", "").isprintable()


def _checks_for(text):
    return PLAIN if _plain(text) else ENGLISH + PLAIN if text.isascii() else for_rare(rare(text))


def check_text(text):
    """[(check, text around it, layers)] for one piece of text, at most one of each check. layers is empty if
    the trick was stored as it is, or [(step, text)] if it was behind a code."""
    return [found[:3] for found in _check(text)]


def _check(text):
    """The same, and with each finding the stored word that it is in."""
    out, seen, places = [], set(), {}
    if not coded(text) and _plain(text):
        if not PLAIN:
            return out
        versions = [((), text)]                         # nothing coded: only the plain-text checks can match
    else:
        versions = [((), text), *((way, d) for d, way in decodings(text))]
    for way, version in versions:
        for c in _checks_for(version):
            if c.id in seen:
                continue
            m = c.find(version)
            if m:
                seen.add(c.id)
                places[c.id] = (way, m.start(), m.end())
                out.append((c, around(version, m.start(), m.end()) + getattr(m, "note", ""),
                            history(text, way, m.start(), m.end()) if way else [],
                            word(text, *stored_place(text, way, m.start(), m.end()))))
    if "direction-without-arabic" in seen and any(has_rtl(v) for _, v in versions):
        out = [x for x in out if x[0].id != "direction-without-arabic"]     # the Arabic was still coded there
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


_PLACE = re.compile(r"\[\d+\]")


def scan(records, limit=2000, allow=None, file="", known=None):
    """records: (where, {field: text}) pairs. Keeps the first `limit` findings, counts them all.
    allow(finding, file) gives a reason to leave a finding out, or None (see allow.py).
    known: what earlier calls found in each text. Names and values repeat a lot, so each is checked once."""
    report, known = Report(), {} if known is None else known

    def check_name(name):
        """The names of a list differ only in their numbers: item[0], item[1]. One of them is enough."""
        return check(_PLACE.sub("[0]", name) if name[-1:] == "]" or "]." in name else name)

    def check(text):
        if len(text) > 300:
            return _check(text)
        if text not in known:
            if len(known) > 10_000:                     # a log can hold endless different values
                known.clear()
            known[text] = _check(text)
        return known[text]

    for where, fields in _until_problem(records, report):
        report.records += 1
        found = [(Finding(c.id, c.severity, where, label, text, bool(layers), layers=layers, word=part), value)
                 for name, value in fields.items()
                 for label, results in ((name, check(value)), ("field name", check_name(name)))
                 for c, text, layers, part in results]
        if not found:
            continue
        kept, key = [], record_key(fields)
        for finding, value in found:
            finding.record = key
            why = allow(finding, file) if allow else None
            if why is None:
                kept.append((finding, value))
                continue
            report.allowed_count += 1
            if len(report.allowed) < limit:
                report.allowed.append((finding, why))
        if kept:
            report.flagged_records += 1
        rate([f for f, _ in kept], fields)              # what a team allowed is not a sign of anything
        for finding, value in kept:
            report.counts[finding.severity] += 1
            report.checks[finding.check] += 1
            if len(report.findings) < limit:
                finding.files = files(fields, value, check)
                report.findings.append(finding)
    return report


def describe(finding):
    """Plain text for the terminal. Everything from the log goes through reveal() first."""
    from .virustotal import describe as answer          # here, not at the top: network code makes every start slower
    c = BY_ID[finding.check]
    how = "".join(f"\n    {name + ':':<16}{reveal(text)}" for name, text in finding.layers[:-1])
    return (f"[{finding.severity.upper()}] {c.title}\n    where:  {reveal(finding.where)}, {reveal(finding.field)}"
            f"{' (was stored in coded form)' if finding.decoded else ''}{how}\n"
            f"    {finding.layers[-1][0] + ' undone:' if finding.layers else 'stored:'} {reveal(finding.text)}\n"
            f"    why:    {c.why}\n    do:     {ADVICE[c.id].todo}\n"
            f"    sure:   {line(finding)}\n    id:     {ids(finding)[0]}\n"
            f"    ATT&CK: {ADVICE[c.id].technique} {ADVICE[c.id].name}"
            + "".join(f"\n    hash:   {f['kind'].upper()} {f['hash']} ({whose(f)})\n            "
                      + (reveal(answer(f["virustotal"])) + "\n            " if "virustotal" in f else "")
                      + f["link"] for f in shown(finding.files)))
