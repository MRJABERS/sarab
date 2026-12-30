"""
How sure a finding is, from 0 to 100. One odd character can be an accident. The same character in a program
that Word started from a temporary folder, next to a second trick, is not. So a finding gets points for what
else the same log record says, and a medium finding with enough of it becomes high.
"""
import re

from .checks import BY_ID, PROGRAM
from .event import about

BASE = {"high": 70, "medium": 45, "low": 15}
RAISE = 20                          # extra points that turn a medium finding into a high one
# what it is: (points, English, Arabic)
SIGNALS = {
    "another": (10, "another trick in the same record", "حيلة أخرى في السجل نفسه"),
    "more": (10, "a third trick in the same record", "حيلة ثالثة في السجل نفسه"),
    "coded": (5, "it was behind a code", "كان مخفيًا خلف ترميز"),
    "program": (10, "it is in the name of a program", "هو في اسم برنامج"),
    "parent": (10, "a document or script program started it", "شغّله برنامج مستندات أو نصوص برمجية"),
    "folder": (5, "it ran from a temporary or download folder", "شُغّل من مجلد مؤقت أو مجلد التنزيلات"),
    "critical": (10, "this file decides how the project is built, or who gets in",
                 "هذا الملف يحدد كيف يُبنى المشروع أو من يدخل إليه"),
}
_PROGRAM = re.compile(PROGRAM, re.I)
_PARENT = re.compile(r"(?:^|[\\/])(?:winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|wscript|"
                     r"cscript|mshta|hh|soffice\.bin)(?:\.exe)?[\"']?$", re.I)
_FOLDER = re.compile(r"[\\/](?:temp|tmp|downloads|shm|public)[\\/]", re.I)


def signals(finding, others, event):
    """The names of what makes this finding more certain. others: the other checks found in the record."""
    out = ["another", "more"][:len(others)]
    if finding.decoded:
        out.append("coded")
    if _PROGRAM.search(finding.text):
        out.append("program")
    if _PARENT.search(event.get("parent", "")):
        out.append("parent")
    if _FOLDER.search(event.get("program", "")):
        out.append("folder")
    return out


def rate(findings, fields):
    """Fills in .score, .signals and .event for the findings of one record, and raises the severity when the
    record says enough. A raise always needs a second trick, so one odd character never becomes high alone."""
    event = about(fields)
    strong = {f.check for f in findings if BY_ID[f.check].severity != "low"}
    for f in findings:
        others = strong - {f.check}
        f.event, f.signals = event, signals(f, others, event)
        extra = sum(SIGNALS[s][0] for s in f.signals)
        f.score = min(100, BASE[f.severity] + extra)
        if f.severity == "medium" and others and extra >= RAISE:
            f.severity, f.raised = "high", True


def line(finding):
    """For people: 85 of 100, because ..."""
    why = ", ".join(SIGNALS[s][1] for s in finding.signals)
    return f"{finding.score} of 100" + (f" ({why})" if why else "")
