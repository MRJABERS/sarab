"""
Scans source code for characters that make code read differently from how it runs: Trojan Source
(CVE-2021-42574), invisible characters in names, lookalike letters (CVE-2021-42694), hidden Unicode
tag text meant for AI coding assistants, and raw terminal codes. Findings use the same Report as logs,
so every output format, allow files and --fail-on work the same way.
"""
import os
from fnmatch import fnmatchcase
from pathlib import Path

from .checks import BY_ID, RTL, Check
from .readers import NOT_LOGS
from .scan import Finding, Report

LATIN = "A-Za-z"
GREEK_CYRILLIC = "\u0370-\u03ff\u0400-\u04ff"

CODE_CHECKS = [
    Check("code-direction-control", "high", "Direction control in source code",
          "A direction override or isolate makes this line display in a different order from how it runs "
          "(Trojan Source, CVE-2021-42574). A reviewer can approve code that does something else.",
          "رمز تحكم بالاتجاه داخل الشيفرة",
          "رمز تجاوز أو عزل للاتجاه يجعل السطر يظهر بترتيب يختلف عن طريقة تنفيذه (هجوم Trojan Source). "
          "قد يوافق المراجع على شيفرة تفعل شيئًا آخر.",
          "[\u202a-\u202e\u2066-\u2069]"),
    Check("code-invisible", "high", "Invisible character in source code",
          "An invisible character can hide inside a name or string, so two names that look the same are different, "
          "or a check compares against something you cannot see.",
          "رمز غير مرئي داخل الشيفرة",
          "قد يختبئ رمز غير مرئي داخل اسم أو نص، فيبدو اسمان متطابقين وهما مختلفان، أو تتم المقارنة بشيء لا تراه.",
          "[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff\u115f\u1160\u3164\uffa0]"),
    Check("code-lookalike", "medium", "Lookalike letters in a name",
          "A word mixes Latin letters with Greek or Cyrillic ones that look the same (CVE-2021-42694), "
          "so a name can imitate another one.",
          "حروف متشابهة داخل اسم",
          "كلمة تخلط حروفًا لاتينية بحروف يونانية أو سيريلية لها الشكل نفسه، فقد يقلّد اسمٌ اسمًا آخر.",
          f"[{LATIN}][{GREEK_CYRILLIC}]|[{GREEK_CYRILLIC}][{LATIN}]"),
    Check("code-hidden-message", "high", "Hidden message for AI tools",
          "Unicode tag characters spell out text that people cannot see but AI coding assistants can read and follow.",
          "رسالة مخفية لأدوات الذكاء الاصطناعي",
          "رموز الوسوم في يونيكود تكتب نصًا لا يراه الناس، لكن مساعدي البرمجة بالذكاء الاصطناعي يقرؤونه وقد ينفذونه.",
          "[\U000e0001\U000e0020-\U000e007f]"),
    Check("code-terminal-codes", "high", "Terminal codes in source code",
          "A raw escape character can hide or rewrite part of the file when it is shown in a terminal, "
          "for example in a diff or with cat.",
          "رموز طرفية داخل الشيفرة",
          "رمز الهروب الخام قد يخفي جزءًا من الملف أو يعيد كتابته عند عرضه في الطرفية، مثل أوامر diff و cat.",
          "\x1b"),
    Check("code-direction-mark", "medium", "Direction mark with no right-to-left text",
          "A left-to-right or right-to-left mark on a line with no Arabic or Hebrew has no clear reason to be there.",
          "علامة اتجاه دون نص من اليمين لليسار",
          "علامة اتجاه في سطر لا يحتوي على عربية أو عبرية، فلا سبب واضح لوجودها.",
          "[\u061c\u200e\u200f]", unless=f"[{RTL}]"),
]
for _c in CODE_CHECKS:
    BY_ID[_c.id] = _c

SKIP_FOLDERS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
                "dist", "build", ".next", "target", "vendor"}
MAX_BYTES = 5 * 1024 * 1024
CONTEXT = 80


def excluded(path, patterns):
    """True if the path, or its name, matches one of the patterns (* and ? work)."""
    text = Path(path).as_posix()
    return any(fnmatchcase(text, p) or fnmatchcase(Path(path).name, p) or fnmatchcase(text, "*/" + p)
               for p in patterns)


def files(paths, exclude=()):
    """Every file under the given paths, in a fixed order, without tool and dependency folders."""
    for path in _walk(paths):
        if not excluded(path, exclude):
            yield path


def _walk(paths):
    for path in paths:
        path = Path(path)
        if path.is_file():
            yield path
            continue
        for root, folders, names in os.walk(path):
            folders[:] = sorted(f for f in folders if f not in SKIP_FOLDERS)
            for name in sorted(names):
                yield Path(root, name)


def read_text(path):
    """The file as text, or None for binary or too big files."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "replace")
    elif data.startswith(NOT_LOGS) or data.count(0) > len(data) * 0.02:
        return None
    else:                                               # one stray zero byte does not make code binary
        text = data.decode("utf-8", "replace")
    return text[1:] if text.startswith("\ufeff") else text      # a BOM at the start is normal


def check_file(text, limit=2000, allow=None):
    """allow(finding) gives a reason to leave a finding out, or None."""
    report = Report(records=1)
    # Only \n, \r\n and \r end a line, as in an editor. splitlines() also ends it at rarer characters,
    # which would make every line number after them wrong.
    for number, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        for c in CODE_CHECKS:
            m = c.find(line)
            if not m:
                continue
            a, b = max(0, m.start() - CONTEXT), min(len(line), m.end() + CONTEXT)
            around = ("…" if a else "") + line[a:b] + ("…" if b < len(line) else "")
            finding = Finding(c.id, c.severity, f"line {number}", f"column {m.start() + 1}", around, False)
            why = allow(finding) if allow else None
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


def scan_code(paths, limit=2000, allow=None, exclude=()):
    """[(file name, Report)] for every text file that has findings, how many files were read, and the
    names of files that were skipped because they are binary or too big."""
    results, read, skipped = [], 0, []
    for path in files(paths, exclude):
        text = read_text(path)
        if text is None:
            skipped.append(path.as_posix())
            continue
        read += 1
        name = path.as_posix()
        report = check_file(text, limit, (lambda f, name=name: allow(f, name)) if allow else None)
        if report.findings or report.allowed:
            results.append((name, report))
    return results, read, skipped
