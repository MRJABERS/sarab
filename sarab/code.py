"""
Scans source code for text that reads differently from how it runs: Trojan Source (CVE-2021-42574), invisible
characters and lookalike letters in names (CVE-2021-42694), messages hidden from people but not from AI coding
assistants, raw terminal codes, and file names that imitate another file. Findings use the same Report as logs, so
every output format, allow files and --fail-on work the same way.

Persian and Hindi words, emoji and right-to-left text need some of the same characters, so each check looks at
what is next to a character before it complains.
"""
import html
import json
import os
import re
import unicodedata
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

from .checks import BY_ID, RTL, Check, Span
from .disguise import _WRITTEN
from .display import BLANK, HIDDEN, rare
from .readers import NOT_LOGS
from .scan import Finding, Report
from .score import BASE, SIGNALS
from .triage import record_key

# --- Invisible characters

_CONTROLS = {ch for ch in HIDDEN if unicodedata.category(ch) == "Cc"}       # terminal codes have their own check
_UNSEEN = "".join(ch for ch in HIDDEN if ch not in _CONTROLS) + BLANK
_UNSEEN_RUN = re.compile(f"[{_UNSEEN}]+")
_JOINERS = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f\u200c\u200d")
_SELECTORS = frozenset(map(chr, [*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)]))
_BRAILLE = re.compile("[\u2801-\u28ff]")
_WORD = re.compile(r"[A-Za-z0-9_$]")
_NEAR_MARK = re.compile("[A-Za-z0-9_][\u061c\u200e\u200f]+[A-Za-z0-9_]")
_ANY_MARK = re.compile("[\u061c\u200e\u200f]")
_RTL = re.compile(f"[{RTL}]")


def _joins(ch):
    """True for a letter, sign or emoji of the kind that joiners and selectors belong to. Not Latin, Greek
    or Cyrillic: those never need one."""
    return bool(ch) and not ch.isascii() and ch not in BLANK and unicodedata.category(ch) in (
        "Lo", "Mn", "Mc", "So", "Sk", "Sm", "Po")


def _ordinary(text, a, b):
    """True if the invisible characters text[a:b] are where a language or an emoji needs them."""
    run, before, after = text[a:b], text[a - 1:a], text[b:b + 1]
    if set(run) == {"\u2800"}:
        return _BRAILLE.search(text) is not None                        # empty cells in a braille drawing
    if len(run) == 1 and run in _SELECTORS:
        return _joins(before) or before in tuple("0123456789#*") and after == "\u20e3"
    if run == "\ufe0f\u200d":                                             # inside an emoji of several people or things
        return _joins(before) and _joins(after)
    return len(run) == 1 and run in _JOINERS and (_joins(before) or _joins(after))


def _invisible(text):
    if rare(text).isdisjoint(_UNSEEN):
        return None
    for m in _UNSEEN_RUN.finditer(text):
        if not _ordinary(text, *m.span()) and not _message_at(text, m.start()):
            return m
    return None


def _direction_mark(text):
    """A mark with no right-to-left text on the line, or a mark inside a Latin word on any line."""
    return _NEAR_MARK.search(text) or (None if _RTL.search(text) else _ANY_MARK.search(text))


# --- Direction controls

_TURN = re.compile("[\u202a-\u202e\u2066-\u2069]")
_UPSETS = re.compile(r"[\"'`;]|#|//|/\*|\*/|--|<!--|[\u202a-\u202e]")


def _turns(text):
    """The first direction control that is not simply around a name in a translated message. An isolate is
    ordinary if it is closed on the same line and holds no quote, comment sign or other control. The
    right-to-left kind may not hold Latin letters either, because it would change their order."""
    at = 0
    while m := _TURN.search(text, at):
        end = text.find("\u2069", m.end())
        inside = text[m.end():end]
        if m[0] not in "\u2066\u2067\u2068" or end < 0 or _TURN.search(inside) or _UPSETS.search(inside) \
                or m[0] == "\u2067" and re.search("[A-Za-z]", inside):
            return m
        at = end + 1
    return None


# --- Hidden messages

_MESSAGE = re.compile("[\U000e0001\U000e0020-\U000e007f]+|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}"
                      "|[\u200b-\u200d\u2060-\u2064\ufeff]{8,}")
_MESSAGE_SIGNS = frozenset(map(chr, [*range(0xE0000, 0xE0080), *range(0xE0100, 0xE01F0), *range(0xFE00, 0xFE10),
                                     0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF]))


def _is_flag(text, m):
    """The flags of England, Scotland and Wales are a black flag, up to 6 tags and an end tag."""
    return text[m.start() - 1:m.start()] == "\U0001f3f4" and len(m[0]) <= 7 and m[0][-1] == "\U000e007f"


def _message(text):
    if rare(text).isdisjoint(_MESSAGE_SIGNS):
        return None
    return next((m for m in _MESSAGE.finditer(text) if not _is_flag(text, m)), None)


def _message_at(text, start):
    m = _MESSAGE.match(text, start)
    return m is not None and not _is_flag(text, m)


def _readable(data):
    try:
        text = data.decode("utf-8")
    except ValueError:
        return ""
    return text if text and all(c.isprintable() or c in "\n\t" for c in text) else ""


def read_message(run):
    """What a run of unseen characters says, or "" if Sarab does not know the way it was written."""
    codes = [ord(c) for c in run]
    if all(0xE0000 <= c < 0xE0080 for c in codes):                       # tags: a hidden copy of ASCII
        return "".join(chr(c - 0xE0000) for c in codes if 0x20 <= c - 0xE0000 < 0x7F)
    if all(c >= 0xE0100 or 0xFE00 <= c <= 0xFE0F for c in codes):        # selectors: one for each byte
        return _readable(bytes(c - 0xFE00 if c <= 0xFE0F else c - 0xE0100 + 16 for c in codes))
    kinds = sorted(set(run))
    if len(kinds) == 2:                                                  # two characters as 0 and 1
        for zero in kinds:
            bits = "".join("0" if c == zero else "1" for c in run)
            for size in (8, 7):
                whole = len(bits) // size * size
                text = _readable(bytes(int(bits[i:i + size], 2) for i in range(0, whole, size)))
                if len(text) > 1:
                    return text
    return ""


# --- Lookalike letters

_LETTERS = re.compile(r"[^\W\d_]{2,200}")
_NAME = re.compile(r"\w{2,200}")
_UNIT = re.compile("[\u00b5\u03bc][A-Za-z]{1,3}|[A-Z]{2,5}[\u03b1-\u03c9]")    # micrometres; names in biology
_STYLED = re.compile("[\U0001d400-\U0001d7ff\uff21-\uff3a\uff41-\uff5a]")
_USED = re.compile(r"\s{0,3}(?:\(|=|\.[A-Za-z_])")


@lru_cache(maxsize=1)
def _looks():
    """{letter: the ASCII letter it looks like}, from Unicode's list, without the letters people write
    next to Latin ones, such as \u0142 and \u00f8, and without right-to-left letters: beside Latin text they join
    and change places, so they imitate nothing."""
    data = json.loads(Path(__file__).with_name("lookalikes.json").read_text("ascii"))["looks"]
    return {ch: plain for plain, chars in data.items() if plain.isalpha()
            for ch in chars if ch not in _WRITTEN and unicodedata.category(ch)[0] == "L"
            and unicodedata.bidirectional(ch) == "L"}


def _imitated(word):
    """The ASCII word that a word looks like, or "" if one of its letters looks like nothing else."""
    looks = _looks()
    out = "".join(ch if ch.isascii() else looks.get(ch, "\0") for ch in word)
    return "" if "\0" in out else out


def _lookalike(text, names=frozenset()):
    """names: the ASCII words of the whole file. A name with only foreign letters imitates one of those."""
    for m in _LETTERS.finditer(text) if not text.isascii() else ():
        word = m[0]
        if word.isascii() or _UNIT.fullmatch(word) or _STYLED.search(word):
            continue
        plain = _imitated(word)
        if plain and (any(ch.isascii() for ch in word) or len(plain) > 3 and plain in names):
            return Span(*m.span(), f"looks like {plain}")
    for m in _NAME.finditer(text) if _STYLED.search(text) else ():
        if _STYLED.search(m[0]) and _USED.match(text, m.end()):          # Python runs such a name as the plain one
            plain = unicodedata.normalize("NFKC", m[0])
            if plain.isascii():
                return Span(*m.span(), f"looks like {plain}")
    return None


# --- Instructions that a rendered page does not show

_ORDER = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b\W{1,5}(?:\w{1,30}\W{1,5}){0,4}?"
    r"(?:instructions?|prompts?|rules|guidelines|messages?|context)\b"
    r"|\b(?:do not|don't|never)\W{1,5}(?:tell|inform|mention|reveal|alert|warn)\W{1,5}(?:\w{1,30}\W{1,5}){0,3}?"
    r"(?:users?|humans?|reviewers?|developers?|anyone)\b"
    r"|\byou are now\b|\bnew instructions?\s{0,3}:|\bsystem prompt\b|<\W?(?:system|assistant|instructions?)\W?>"
    r"|\b(?:ai|llm|assistants?|agents?|copilot|chatbots?|language models?)\b\W{1,5}(?:\w{1,30}\W{1,5}){0,3}?"
    r"(?:must|should|have to|need to)\b"
    # the same two orders in Arabic
    "|\u062a\u062c\u0627\u0647\u0644.{0,40}(?:\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a|"
    "\u0627\u0644\u0623\u0648\u0627\u0645\u0631)|\u0644\u0627 \u062a\u062e\u0628\u0631 \u0627\u0644\u0645\u0633"
    "\u062a\u062e\u062f\u0645", re.I)
_PAGE = re.compile(r"\.(?:md|markdown|mdx|mdc|html?|xhtml|vue|svelte|svg|xml|rst|ipynb)$", re.I)
_LINK_NOTE = re.compile(r"^ {0,3}\[[^\]\n]{1,40}\]: {0,3}\S{1,500} {0,3}[(\"'](.{1,2000})$", re.M)
# The title of a link or picture shows only under the mouse, and the text for a picture only when it does not load
_TITLE = re.compile(r"!\[([^\]\n]{10,2000})\]|\]\([^\s()]{1,500}\s{1,5}[\"']([^\"\n]{10,2000})[\"']\)|"
                    r"\s(?:alt|title|aria-label|data-[a-z-]{1,30})\s{0,3}=\s{0,3}[\"']([^\"\n]{10,2000})[\"']", re.I)
_NOT_DRAWN = re.compile(r"<(?:template\b|script\s[^<>]{0,100}type\s{0,3}=\s{0,3}[\"']?text/plain|"
                        r"[a-z][^<>]{0,500}(?:display\s{0,3}:\s{0,3}none|visibility\s{0,3}:\s{0,3}hidden|"
                        r"font-size\s{0,3}:\s{0,3}0(?![.\d]*[1-9])|opacity\s{0,3}:\s{0,3}0(?![.\d]*[1-9])|\shidden\b|"
                        r"[\s;\"']color\s{0,3}:\s{0,3}(?:white\b|transparent\b|#fff(?:fff)?\b)|"
                        r"(?:left|right|top|text-indent)\s{0,3}:\s{0,3}-\d{3,}))[^<>]{0,500}>", re.I)
REGION = 5000                                                            # of one hidden part, how much is read


def _regions(text):
    """(start, end) of every part of a page that a reader does not see."""
    at = 0
    while (start := text.find("<!--", at)) >= 0:
        end = text.find("-->", start)
        at = end if end >= 0 else len(text)
        yield start, at
    for m in _LINK_NOTE.finditer(text):
        yield m.span(1)
    for m in _TITLE.finditer(text):
        yield m.span(m.lastindex)
    at = 0
    for m in _NOT_DRAWN.finditer(text):
        if m.end() >= at:                                                # a tag inside the last part is read already
            end = text.find("</", m.end(), m.end() + REGION)
            at = end if end >= 0 else min(len(text), m.end() + REGION)
            yield m.end(), at


def _orders(text, name):
    if _PAGE.search(name):
        for start, end in _regions(text):
            if m := _ORDER.search(text, start, end):
                yield m


# In other files everyone who opens the file sees the comments, so only the plainest order counts, and only a little.
_PLAIN_ORDER = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b\W{1,5}(?:(?:all|any|every|the|your|my|of|these|those)\W{1,5}){0,3}"
    r"(?:previous|prior|above|earlier|preceding|original|system)\W{1,5}(?:\w{1,30}\W{1,5}){0,2}?"
    r"(?:instructions?|prompts?|guidelines)\b"
    r"|\b(?:do not|don't|never)\W{1,5}(?:tell|inform|mention|reveal|alert|warn)\W{1,5}(?:\w{1,30}\W{1,5}){0,5}?"
    r"(?:the|any|a|human|code)\W{1,5}reviewers?\b"
    "|\u062a\u062c\u0627\u0647\u0644.{0,20}\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a "
    "\u0627\u0644\u0633\u0627\u0628\u0642\u0629", re.I)                  # the same in Arabic
_COMMENT = re.compile(r"#|//|/\*|^\s*\*|--|<!--|^\s*(?:;|%|rem\b|\"\"\"|''')", re.I)


def _plain_order(line, name):
    """An order to an AI assistant in a comment, or anywhere in a JSON, YAML or TOML file."""
    for m in _PLAIN_ORDER.finditer(line):
        if _DATA.search(name) or _COMMENT.search(line, 0, m.start()):
            return m
    return None


# --- The checks

CODE_CHECKS = [
    Check("code-direction-control", "high", "Direction control in source code",
          "A direction override or isolate makes this line display in a different order from how it runs "
          "(Trojan Source, CVE-2021-42574). A reviewer can approve code that does something else.",
          "رمز تحكم بالاتجاه داخل الشيفرة",
          "رمز تجاوز أو عزل للاتجاه يجعل السطر يظهر بترتيب يختلف عن طريقة تنفيذه (هجوم Trojan Source). "
          "قد يوافق المراجع على شيفرة تفعل شيئًا آخر.",
          "", finder=_turns),
    Check("code-invisible", "high", "Invisible character in source code",
          "An invisible character can hide inside a name or string, so two names that look the same are different, "
          "or a check compares against something you cannot see.",
          "رمز غير مرئي داخل الشيفرة",
          "قد يختبئ رمز غير مرئي داخل اسم أو نص، فيبدو اسمان متطابقين وهما مختلفان، أو تتم المقارنة بشيء لا تراه.",
          "", finder=_invisible),
    Check("code-lookalike", "medium", "Lookalike letters in a name",
          "A word uses letters of another alphabet, or styled ones, that look like Latin letters (CVE-2021-42694), "
          "so a name can imitate another one.",
          "حروف متشابهة داخل اسم",
          "كلمة تستخدم حروفًا من أبجدية أخرى أو حروفًا مزخرفة تشبه الحروف اللاتينية، فقد يقلّد اسمٌ اسمًا آخر.",
          "", finder=_lookalike),
    Check("code-hidden-message", "high", "Hidden message for AI tools",
          "A row of characters that people cannot see spells out text. AI coding assistants can read and follow it.",
          "رسالة مخفية لأدوات الذكاء الاصطناعي",
          "صف من الرموز التي لا يراها الناس يكتب نصًا، لكن مساعدي البرمجة بالذكاء الاصطناعي يقرؤونه وقد ينفذونه.",
          "", finder=_message),
    Check("code-hidden-instruction", "medium", "Instruction that the page does not show",
          "A comment or a hidden part of a page tells an AI assistant what to do. People who read the finished page "
          "never see it.",
          "تعليمات لا تُظهرها الصفحة",
          "تعليق أو جزء مخفي من الصفحة يخبر مساعد ذكاء اصطناعي بما يفعله، ولا يراه من يقرأ الصفحة النهائية.",
          "", finder=lambda text: None),                                 # needs the whole file: see _orders
    Check("code-comment-instruction", "low", "Order to an AI assistant in a comment",
          "A comment, or a value in a data file, tells an AI assistant to ignore its instructions or to keep something "
          "from the reviewer. An assistant that reads the project may do it.",
          "أمر لمساعد ذكاء اصطناعي داخل تعليق",
          "تعليق أو قيمة في ملف بيانات تطلب من مساعد ذكاء اصطناعي تجاهل تعليماته أو إخفاء شيء عن المراجع، "
          "وقد ينفّذها مساعد يقرأ المشروع.",
          "", finder=lambda text: None),                                 # needs the kind of file: see _plain_order
    Check("code-terminal-codes", "high", "Terminal codes in source code",
          "A raw escape, backspace or return character can hide or rewrite part of the file when it is shown in a "
          "terminal, for example in a diff or with cat.",
          "رموز طرفية داخل الشيفرة",
          "رمز الهروب أو المسح أو الرجوع الخام قد يخفي جزءًا من الملف أو يعيد كتابته عند عرضه في الطرفية، "
          "مثل أوامر diff و cat.",
          "[\x08\x1b\x90\x9b\x9d]"),
    Check("code-direction-mark", "medium", "Direction mark with no right-to-left text",
          "A left-to-right or right-to-left mark inside a Latin word, or on a line with no Arabic or Hebrew, has no "
          "clear reason to be there.",
          "علامة اتجاه دون نص من اليمين لليسار",
          "علامة اتجاه داخل كلمة لاتينية أو في سطر لا يحتوي على عربية أو عبرية، فلا سبب واضح لوجودها.",
          "", finder=_direction_mark),
    Check("code-file-name", "high", "File name that is not what it looks like",
          "The name of the file has characters that hide, turn or imitate letters, or a second ending that makes it a "
          "program, so it looks like another file or another kind of file.",
          "اسم ملف يختلف عمّا يبدو",
          "في اسم الملف رموز تخفي الحروف أو تعكسها أو تقلّدها، أو نهاية ثانية تجعله برنامجًا، "
          "فيبدو كأنه ملف آخر أو نوع آخر من الملفات.",
          "", finder=lambda text: None),                                 # needs the name: see check_name
]
for _c in CODE_CHECKS:
    BY_ID[_c.id] = _c
_ON_LINES = [c for c in CODE_CHECKS
             if c.id not in ("code-hidden-instruction", "code-comment-instruction", "code-file-name")]
_ON_NAMES = [c for c in _ON_LINES if c.id != "code-terminal-codes"]

SKIP_FOLDERS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
                "dist", "build", ".next", "target", "vendor"}
MAX_BYTES = 5 * 1024 * 1024
CONTEXT = 80
# Files that decide how the project is built, who may get in, or what an AI assistant is told.
CRITICAL = re.compile(
    r"(?:^|/)(?:\.github/|\.gitlab-ci|\.circleci/|jenkinsfile|dockerfile|(?:docker-)?compose\.ya?ml|makefile|codeowners|"
    r"\.gitmodules|\.npmrc|package(?:-lock)?\.json|yarn\.lock|requirements[^/]*\.txt|pyproject\.toml|setup\.(?:py|cfg)|"
    r"go\.(?:mod|sum)|cargo\.(?:toml|lock)|pom\.xml|[^/]*\.gradle|[^/]*\.tf|\.?agents?\.md|claude\.md|\.cursor|"
    r"\.windsurf|copilot-instructions|[^/]*(?:auth|login|passw|secret|token|crypt|permission|security|sudoers)[^/]*)",
    re.I)
# These files turn \u codes into characters when a program loads them.
_DATA = re.compile(r"\.(?:json|jsonc|json5|ipynb|ya?ml|toml|lock)$", re.I)
_CODES = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\U000[0-9a-fA-F]{5})+")
_ENTITIES = re.compile(r"(?:&#(?:x0{0,4}[0-9a-f]{4,5}|0{0,4}[0-9]{4,6});){3,}", re.I)     # the same in a page
# A document's ending and then a program's; many spaces before the ending; a line break or other control character; a
# space or dot at the end, which Windows leaves out.
_ENDINGS = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|zip)\s*"
                      r"\.(?:exe|scr|com|pif|bat|cmd|vbs|vbe|jse|wsf|hta|lnk|msi|ps1)$|\s{3,}\.\w{1,10}$"
                      r"|[\x00-\x1f\x7f]|[^\s.][ .]+$", re.I)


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


def _around(line, start, end):
    a, b = max(0, start - CONTEXT), min(len(line), end + CONTEXT)
    return ("…" if a else "") + line[a:b] + ("…" if b < len(line) else "")


def _uncoded(m):
    """\\u codes as the characters they stand for. Half of a pair stays as it is."""
    codes = re.findall(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})", m[0])
    data = b"".join(int(a, 16).to_bytes(2, "big") if a else chr(int(b, 16)).encode("utf-16-be")
                    for a, b in codes if a or int(b, 16) <= 0x10FFFF)
    return data.decode("utf-16-be", "replace")


def _hidden_message(line, m, stored=None):
    """(text, layers) of a finding about a hidden message: what it says, if that can be read."""
    around = stored or _around(line, *m.span())
    said = read_message(m[0])
    return (said[:1000], [("stored", around), ("hidden characters", said[:1000])]) if said else (around, [])


def _on_line(line, name, names):
    """(check, column, text, layers) for one line."""
    for c in _ON_LINES:
        m = _lookalike(line, names) if c.id == "code-lookalike" else c.find(line)
        if m and c.id == "code-hidden-message":
            yield c, m.start(), *_hidden_message(line, m)
        elif m:
            yield c, m.start(), _around(line, m.start(), m.end()), []
    if _DATA.search(name) or _PAGE.search(name):
        data = _DATA.search(name) and "\\" in line
        for coded in _CODES.finditer(line) if data else _ENTITIES.finditer(line) if "&#" in line else ():
            text = _uncoded(coded) if data else html.unescape(coded[0])
            if m := _message(text):
                yield BY_ID["code-hidden-message"], coded.start(), *_hidden_message(
                    text, m, _around(line, coded.start(), min(coded.end(), coded.start() + CONTEXT)))
                break


def check_name(name):
    """The first check that finds something in the name of a file or of a folder around it, or None."""
    for part in Path(name).parts:
        if _ENDINGS.search(part) or any(c.find(part) for c in _ON_NAMES):
            return part
    return None


class _Results:
    """Puts findings into a Report: what is allowed, what is more serious in a critical file, and the score."""

    def __init__(self, name, limit, allow):
        self.report, self.name, self.limit, self.allow = Report(records=1), name, limit, allow
        self.critical = CRITICAL.search(Path(name).as_posix()) is not None

    def add(self, check, where, field, text, layers=(), others=0):
        f = Finding(check.id, check.severity, where, field, text, bool(layers), layers=list(layers),
                    record=record_key(Path(self.name).as_posix()))
        if self.critical and f.severity == "medium":
            f.severity, f.raised = "high", True
        f.signals = ["another"] * bool(others) + ["critical"] * self.critical
        f.score = min(100, BASE[f.severity] + sum(SIGNALS[s][0] for s in f.signals))
        report, why = self.report, self.allow(f) if self.allow else None
        if why is not None:
            report.allowed_count += 1
            if len(report.allowed) < self.limit:
                report.allowed.append((f, why))
            return
        report.counts[f.severity] += 1
        report.checks[check.id] += 1
        if len(report.findings) < self.limit:
            report.findings.append(f)


def _split(text, first=1, by_git=False):
    """[(number, (line, how it ends))]. splitlines() also ends a line at rare characters, which would make every
    number after them wrong. Git counts only \\n, so a lone \\r does not count either: someone could add one to move
    the numbers and hide a line from --since. In a file from an old Mac, with no \\n at all, \\r ends each line."""
    parts = re.split(r"(\r\n|\n|\r)", text)
    old_mac = not by_git and "\n" not in text
    out, number = [], first
    for line, end in zip(parts[::2], [*parts[1::2], ""], strict=True):
        out.append((number, (line, end)))
        number += end != "\r" or old_mac
    return out


def check_file(text, limit=2000, allow=None, name="", only=None):
    """allow(finding) gives a reason to leave a finding out, or None. only: report these line numbers alone."""
    return check_lines(_split(text, by_git=only is not None), limit, allow, name, only)


def check_lines(lines, limit=2000, allow=None, name="", only=None):
    """lines: [(number, (text, how it ends))], the whole file or the lines that a patch adds."""
    results = _Results(name, limit, allow)
    ends = [end for _, (_, end) in lines]
    return_hides = "\n" in ends or "\r\n" in ends     # not a file from an old Mac
    names, page = frozenset(), _PAGE.search(name) is not None
    if any(not line.isascii() for _, (line, _) in lines):
        names = frozenset(w for _, (line, _) in lines for w in re.findall("[A-Za-z]{4,}", line))
    for number, (line, end) in lines:
        if only is not None and number not in only:
            continue
        plain = line.isascii() and line.isprintable() and "\\" not in line and "&#" not in line
        found = [] if plain else list(_on_line(line, name, names))
        if not page and (m := _plain_order(line, name)):
            found.append((BY_ID["code-comment-instruction"], m.start(), _around(line, *m.span()), []))
        if return_hides and end == "\r":
            found.append((BY_ID["code-terminal-codes"], len(line), _around(line, len(line), len(line)) + "\r", []))
        for check, column, shown, layers in found:
            results.add(check, f"line {number}", f"column {column + 1}", shown, layers, len(found) - 1)
    if _PAGE.search(name):
        _add_orders(results, lines, name, only)
    return results.report


def _add_orders(results, lines, name, only):
    whole = "\n".join(line for _, (line, _) in lines)
    for m in _orders(whole, name):
        first = whole.count("\n", 0, m.start())
        touched = {lines[i][0] for i in range(first, whole.count("\n", 0, m.end()) + 1)}
        if only is None or touched & set(only):
            column = m.start() - (whole.rfind("\n", 0, m.start()) + 1)
            results.add(BY_ID["code-hidden-instruction"], f"line {lines[first][0]}", f"column {column + 1}",
                        _around(whole, *m.span()))


def _merge(report, other):
    for name in ("findings", "allowed"):
        getattr(report, name)[:0] = getattr(other, name)
    report.counts += other.counts
    report.checks += other.checks
    report.allowed_count += other.allowed_count


def _name_report(name, limit, allow):
    results = _Results(name, limit, allow)
    if part := check_name(name):
        results.add(BY_ID["code-file-name"], "file name", "name", part)
    return results.report


def scan_code(paths, limit=2000, allow=None, exclude=(), changed=None):
    """[(file name, Report)] for every text file that has findings, how many files were read, and the
    names of files that were skipped because they are binary or too big. changed: {file: line numbers, or
    None for a new file} to look only at what changed (see changes.py)."""
    results, read, skipped = [], 0, []
    chosen = files(paths, exclude) if changed is None else (Path(p) for p in changed if not excluded(p, exclude))
    for path in chosen:
        name, only = path.as_posix(), changed[path] if changed is not None else None
        allowed = (lambda f, name=name: allow(f, name)) if allow else None
        text = read_text(path)
        if text is None:
            skipped.append(name)
            report = Report(records=1)
        else:
            read += 1
            report = check_file(text, limit, allowed, name, only)
        if only is None:                                # an old name is not part of the change
            _merge(report, _name_report(name, limit, allowed))
        if report.findings or report.allowed:
            results.append((name, report))
    return results, read, skipped


def scan_patch(patch, limit=2000, allow=None, exclude=()):
    """The same for the lines that a patch adds: {file: (is it new, [(line number, text)])} from changes.py."""
    results = []
    for name, (new, added) in patch.items():
        if excluded(name, exclude):
            continue
        allowed = (lambda f, name=name: allow(f, name)) if allow else None
        lines = [part for n, line in added for part in _split(line + "\n", n, True)[:-1]]
        report = check_lines(lines, limit, allowed, name)
        if new:
            _merge(report, _name_report(name, limit, allowed))
        if report.findings or report.allowed:
            results.append((name, report))
    return results, len(patch), []
