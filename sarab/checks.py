"""
The checks Sarab runs on every piece of text in a log. Each one looks for text that reads
differently from what is stored. Normal Arabic, Persian and other languages should stay quiet.

Log text can come from an attacker, so a pattern must never use an open-ended repeat that can restart
at many places (such as "word.*x"): a long crafted line would freeze the scan. Use limits like {0,200}.
"""
import re
import unicodedata
from dataclasses import dataclass

from bidi import get_display

from . import disguise
from .display import BLANK, DIRECTION, HIDDEN, rare

RTL = "\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc"
DIGITS = "\u0660-\u0669\u06f0-\u06f9"
# Digits of every script, apart from wide and styled ones, which have their own checks. Unicode has no digits after
# U+1FFFF, and looking there too would make every start a third of a second slower.
_NUMBERS = "".join(ch for ch in map(chr, range(0x80, 0x20000)) if unicodedata.category(ch) == "Nd"
                   and not "\uff10" <= ch <= "\uff19" and not "\U0001d7ce" <= ch <= "\U0001d7ff")
ODD_DIGITS = "".join(f"{ch}-{chr(ord(ch) + 9)}" for ch in _NUMBERS if unicodedata.digit(ch) == 0)
PROGRAM = (r"\.(?:exe|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|msi|msc|cpl|dll|jar|iso|img|"
           r"sh|py|pl|rb|elf|bin|run|apk|desktop)(?![A-Za-z0-9])")
# Greek and Cyrillic letters that look the same as Latin ones.
LOOKALIKE = ("\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03bf"
             "\u0405\u0406\u0408\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425"
             "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0455\u0456\u0458\u04bb\u04cf\u0501\u051b\u051d")
INVISIBLE = frozenset(HIDDEN + BLANK + DIRECTION) | {chr(c) for c in range(0xE0000, 0xE0080)}
# not the control codes, which programs leave behind, nor the marks that belong to an emoji
_UNSEEN = "".join(ch for ch in HIDDEN + BLANK if ch >= "\u00ad" and ch != "\ufeff" and not "\ufe00" <= ch <= "\ufe0f")
_TURNS = DIRECTION.replace("\u202d", "").replace("\u202e", "")         # those two have their own check
FINE_LIMIT = 50
SEVERITIES = ("high", "medium", "low")


@dataclass(frozen=True)
class Check:
    id: str
    severity: str
    title: str
    why: str
    title_ar: str
    why_ar: str
    pattern: str
    unless: str = ""            # stay quiet if this is also found
    needs: str = ""             # stay quiet unless this is also found
    flags: int = 0
    finder: object = None       # a function used instead of the pattern (see domains.py)
    only_with: frozenset = None     # the pattern needs one of these characters: a quick look keeps it fast
    also: object = None         # a function to try when the pattern finds nothing (see disguise.py)
    fine: object = None         # a function that says a match is ordinary after all; then the next one is tried
    plain: bool = False         # also run on plain English text (most checks look for special characters)

    def find(self, text):
        if self.only_with and self.only_with.isdisjoint(rare(text)):
            return self.also(text) if self.also else None
        if self.finder:
            return self.finder(text)
        m = _compiled(self.pattern, self.flags).search(text)
        for _ in range(FINE_LIMIT):                     # after that many, a match counts whatever it is
            if not (m and self.fine and self.fine(text, m)):
                break
            m = _compiled(self.pattern, self.flags).search(text, m.end())
        if m and self.unless and _compiled(self.unless, 0).search(text):
            return None
        if m and self.needs and not _compiled(self.needs, re.I).search(text):
            return None
        return m or (self.also(text) if self.also else None)


_cache = {}


def _compiled(pattern, flags):
    if (pattern, flags) not in _cache:
        _cache[pattern, flags] = re.compile(pattern, flags)
    return _cache[pattern, flags]


CHECKS = [
    Check("direction-in-program", "high", "Direction character in a program name",
          "A hidden character changes the order the name is drawn in, so a program can look like a document.",
          "رمز اتجاه مخفي داخل اسم برنامج",
          "رمز مخفي يغيّر ترتيب عرض الاسم، فقد يظهر البرنامج كأنه مستند.",
          rf"[{DIRECTION}][^\\/\r\n\"]{{0,200}}{PROGRAM}|\.[{DIRECTION}]{{1,5}}{PROGRAM[2:]}", flags=re.I,
          only_with=frozenset(DIRECTION), fine=lambda text, m: _drawn_the_same(text, m)),
    Check("override", "high", "Text forced to display backwards",
          "U+202E or U+202D forces letters to be drawn in a chosen order. Normal Arabic typing does not need them.",
          "نص مُجبَر على الظهور بالعكس",
          "الرمزان U+202E و U+202D يفرضان ترتيبًا معيّنًا للحروف، والكتابة العربية العادية لا تحتاج إليهما.",
          "[\u202d\u202e]", only_with=frozenset("\u202d\u202e")),
    Check("hidden-in-word", "high", "Hidden character inside a word",
          "An invisible character splits a Latin word. It looks normal, but searches and rules for the word miss it.",
          "رمز مخفي داخل كلمة",
          "رمز غير مرئي يقسم كلمة لاتينية. تبدو طبيعية، لكن البحث والقواعد لا تتعرّف عليها.",
          # between two letters, at the edge of a word that goes on (mimikatz_.exe, \\_mimikatz), or in
          # front of a program name that starts the text
          rf"[A-Za-z0-9][{HIDDEN}{BLANK}{_TURNS}\U000e0000-\U000e007f]+[A-Za-z0-9]|[A-Za-z0-9][{HIDDEN}]+[./\\_:@=+-][A-Za-z0-9]"
          rf"|[ ./\\_:@=+(-][{HIDDEN}]+[A-Za-z0-9]|(?:^|[\"'>])[{HIDDEN}]+[A-Za-z0-9][\w.-]{{0,80}}{PROGRAM}"
          # one tag that is not part of a flag, or a sign that picks the form of a Chinese letter, after an English one
          "|(?<![\U0001f3f4\U000e0020-\U000e007f])[\U000e0020-\U000e007f]|[\x20-\x7e][\U000e0100-\U000e01ef]"
          # a whole value, such as an account name, with one at its edge. Files may start with U+FEFF
          rf"|\A(?:[{_UNSEEN}]+[A-Za-z0-9_.@\\ -]{{2,64}}|[A-Za-z0-9_.@\\ -]{{2,64}}[{_UNSEEN}\ufeff]+)\Z",
          flags=re.I, only_with=INVISIBLE),
    Check("padded-extension", "high", "File ending pushed out of view",
          "A long blank gap, or a character that ends the text early, hides the real file ending, so only the "
          "harmless-looking part is visible.",
          "امتداد الملف مدفوع خارج الشاشة",
          "فراغ طويل، أو رمز ينهي النص مبكرًا، يخفي الامتداد الحقيقي، فلا يظهر إلا الجزء الذي يبدو آمنًا.",
          rf"(?:[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000{BLANK}]{{10}}|[{BLANK}]{{2}}){PROGRAM}", flags=re.I,
          also=lambda text: None if text.isprintable() else _ENDED.search(text)),
    Check("terminal-codes", "high", "Codes that rewrite the terminal",
          "These codes can erase or hide part of the line when the log is viewed in a terminal.",
          "رموز تعيد كتابة شاشة الطرفية",
          "هذه الرموز قد تمسح جزءًا من السطر أو تخفيه عند عرض السجل في الطرفية.",
          r"\x1b\[[0-9;]{0,40}[A-HJKSTfsu]|\x1b\[(?:[0-9;]{0,40};)?8m|\x1b\]|\x9b|\x08"
          # start over, go back to a saved place, device messages, a second screen, text in its background's colour
          r"|\x1b[c78PX^_]|\x1b\[\?(?:47|104[79])[hl]|\x1b\[(?:[0-9;]{0,40};)?3([0-7]);4\1m",
          only_with=frozenset("\x1b\x9b\x08")),
    Check("invisible-tags", "high", "Invisible message",
          "A row of unseen characters can carry a whole hidden message. AI tools may read it even when people can't.",
          "رسالة غير مرئية",
          "صف من الرموز غير المرئية قد يحمل رسالة مخفية كاملة، وقد تقرؤها أدوات الذكاء الاصطناعي دون أن يراها الناس.",
          # A flag such as Scotland's is a black flag and up to 6 tags, so those are left out. Then two tricks with
          # the same goal: a row of variation selectors, one for each letter, and a row of zero-width characters.
          "(?<![\U0001f3f4\U000e0020-\U000e007e])[\U000e0020-\U000e007e]{2}|\U0001f3f4[\U000e0020-\U000e007e]{7}"
          "|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3}|[\u200b-\u200d\u2060-\u2064\ufeff]{8}", only_with=INVISIBLE),
    Check("lookalike-letters", "medium", "Lookalike letters from another alphabet",
          "A Latin word contains a letter from another alphabet, or a fancy version of a letter, that looks the same.",
          "حروف متشابهة من أبجدية أخرى",
          "كلمة لاتينية تحتوي على حرف من أبجدية أخرى، أو على شكل مزخرف من الحرف، يبدو مثله.",
          rf"[A-Za-z][{LOOKALIKE}]|[{LOOKALIKE}][A-Za-z]", only_with=frozenset(LOOKALIKE), also=disguise.letters),
    Check("digit-in-word", "medium", "Arabic digit inside a Latin word",
          "Some Arabic digits look like letters, for example \u0665 and o.",
          "رقم عربي داخل كلمة لاتينية",
          "بعض الأرقام العربية تشبه الحروف اللاتينية، مثل \u0665 والحرف o.",
          rf"[A-Za-z][{DIGITS}]+[A-Za-z0-9]|[0-9][{DIGITS}]+[A-Za-z]", only_with=frozenset(_NUMBERS)),
    Check("marks-in-word", "medium", "Foreign mark inside a Latin word",
          "Tatweel, a vowel mark or a similar sign splits a Latin word, so searches and rules for the word miss it.",
          "علامة من كتابة أخرى داخل كلمة لاتينية",
          "تطويل أو حركة أو علامة مشابهة تقسم كلمة لاتينية، فلا يتعرّف عليها البحث ولا القواعد.",
          "[A-Za-z0-9][\u0640\u064b-\u065f\u0670]+[A-Za-z0-9]", also=disguise.marks,
          only_with=frozenset("\u0640\u0670") | {chr(c) for c in range(0x64B, 0x660)}),
    Check("arabic-port", "medium", "Port or address in Arabic or other digits",
          "Some programs read these digits as normal numbers, but a search for the normal number misses them.",
          "منفذ أو عنوان بأرقام عربية أو غيرها",
          "بعض البرامج تقرأ الأرقام العربية وغيرها كأرقام عادية، لكن البحث عن الرقم العادي لا يجدها.",
          # the number may be in quotes, and end at a quote or < when the log is JSON or XML
          rf"(?<!mkdir)(?<!cp)(?<!rsync)(?:^|[\s\"'>])--?(?:local|remote|[a-z]{{0,5}})?-?p(?:ort)?[ =:]?\\{{0,2}}[\"']?"
          rf"(?=[0-9]{{0,4}}[{ODD_DIGITS}])[0-9{ODD_DIGITS}]{{2,5}}"
          rf"(?![^\s\"'\\<,;)\]}}&])"
          rf"|(?<![0-9{ODD_DIGITS}.])(?=[0-9.]{{0,14}}[{ODD_DIGITS}])(?:[0-9{ODD_DIGITS}]{{1,3}}\.){{3}}"
          rf"[0-9{ODD_DIGITS}]{{1,3}}(?![0-9{ODD_DIGITS}.])", flags=re.I, only_with=frozenset(_NUMBERS)),
    Check("wide-characters", "medium", "Wide characters in a command or address",
          "Some Windows programs quietly turn wide characters into normal ones. Rules see them as different.",
          "حروف عريضة داخل أمر أو عنوان",
          "بعض برامج ويندوز تحوّل الحروف العريضة إلى عادية دون تنبيه، بينما تراها القواعد مختلفة.",
          "[\uff01-\uff5e]", unless="[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]",
          only_with=frozenset(map(chr, range(0xFF01, 0xFF5F)))),
    Check("odd-dash", "medium", "Unusual dash in a PowerShell command",
          "PowerShell accepts long dashes as a normal dash. A rule that searches for the normal one can miss it.",
          "شرطة غير معتادة في أمر PowerShell",
          "يقبل PowerShell الشرطات الطويلة كأنها عادية، وقد لا تكتشفها القواعد التي تبحث عن الشرطة العادية.",
          "\\s[\u2013\u2014\u2015][A-Za-z]", needs="powershell|pwsh", only_with=frozenset("\u2013\u2014\u2015")),
    Check("imitates-program", "high", "Name disguised as a known program or folder",
          "The word looks like the name of a program that attackers use or imitate, or of a Windows folder, but it is "
          "stored with different characters. Searches and rules for the real name miss it.",
          "اسم متنكّر كبرنامج أو مجلد معروف",
          "تبدو الكلمة كاسم برنامج يستخدمه المهاجمون أو يقلّدونه، أو كمجلد من مجلدات ويندوز، لكنها مخزّنة برموز مختلفة، "
          "فلا يجدها البحث ولا القواعد الخاصة بالاسم الحقيقي.",
          "", finder=disguise.imitates, plain=True),
    Check("disguised-sign", "medium", "Sign that looks like a slash, dot, colon or dash",
          "A command, path or address contains a sign from another part of Unicode that looks like the normal one. "
          "Some programs turn it into the normal one; rules see it as different.",
          "علامة تشبه الشرطة أو النقطة أو النقطتين",
          "يحتوي أمر أو مسار أو عنوان على علامة تشبه العلامة العادية. "
          "بعض البرامج تحوّلها إلى العادية، بينما تراها القواعد مختلفة.",
          "", finder=disguise.signs),
    Check("odd-space", "medium", "Unusual space in a command",
          "This space is not the one from the space bar. It looks the same, but a rule that expects a normal space "
          "does not match.",
          "مسافة غير معتادة في أمر",
          "هذه المسافة ليست مسافة لوحة المفاتيح. تبدو مثلها، لكن القاعدة التي تتوقع مسافة عادية لا تطابقها.",
          "", finder=disguise.spaces),
    Check("direction-without-arabic", "medium", "Direction character with no Arabic text",
          "Direction characters are normal next to Arabic or Hebrew. Here there is none, "
          "so it has no clear reason to be there.",
          "رمز اتجاه دون نص عربي",
          "رموز الاتجاه طبيعية مع العربية أو العبرية، لكن لا يوجد هنا نص منهما، فلا سبب واضح لوجودها.",
          "", finder=lambda text: _direction(text), only_with=frozenset(DIRECTION)),
    Check("overwritten-line", "medium", "Line that overwrites itself",
          "A carriage return in the middle makes a terminal draw the end of the line over the beginning.",
          "سطر يكتب فوق نفسه",
          "رمز الرجوع في منتصف السطر يجعل الطرفية تعرض نهايته فوق بدايته.",
          # not when only a quote, or a \n written as text, follows: scripts and recorded keys look like that
          r"[^\r\n]\r(?!\\n|[\"']?(?:[\r\n]|$))[^\r\n]", only_with=frozenset("\r")),
    Check("swapped-names", "low", "Names may appear swapped in a copy that deletes",
          "Two Arabic names side by side are drawn right to left, so source and destination can look swapped. This "
          "command also deletes files in one of them, so mixing them up can wipe a folder.",
          "قد تظهر الأسماء معكوسة في نسخ يحذف الملفات",
          "اسمان عربيان متجاوران يُعرضان من اليمين إلى اليسار، فقد يبدو المصدر والوجهة معكوسين. "
          "وهذا الأمر يحذف ملفات من أحدهما، فقد يؤدي الخلط بينهما إلى مسح مجلد كامل.",
          "", finder=lambda text: _swapped(text)),
]
# invoice.txt, a character where some programs stop reading, .exe
_ENDED = re.compile(rf"\w\.[a-z0-9]{{2,5}}[\x00\x0b\x0c\x85\u2028\u2029]{PROGRAM}", re.I)
_COPY = re.compile(r"(?<!- )\b(?:robocopy|rsync|rclone)(?:\.exe)?(?:\\*\")?\s", re.I)
# What makes such a copy delete files. An ordinary copy, move or rename of two Arabic names is everyday work: nothing
# in it is disguised, and mixing up the names does no harm to a folder.
_DELETES = re.compile(r"\s(?:[/-](?:mir|purge|move?)|--(?:del|delete|remove-source-files)(?:-[a-z]{1,20})?|sync|move)"
                      r"(?=[\s\\\"',<]|$)", re.I)
# "in quotes" or \"in quotes\" or 'in quotes', or up to a space
_VALUE = re.compile(r"\\*\"[^\"]*\"|'[^'\n]*'|[^\s\"<]+")
# The end of the command inside a longer record: ", "User": in JSON, or " User=" in key="value" lines
_NEXT_FIELD = re.compile(r"\\*\"\s{0,3}(?:,\s{0,3}\\*\"[^\"\\]{1,80}\\*\"\s{0,3}:|\s[\w.@-]{1,60}=\\*\")")
_LATIN = re.compile("[A-Za-z]")
_RTL = re.compile(f"[{RTL}]")


@dataclass(frozen=True)
class Span:
    """Behaves like a regex match for the scanner. note: what to add to the text shown."""
    a: int
    b: int
    note: str = ""

    def start(self):
        return self.a

    def end(self):
        return self.b


# Windows itself writes U+200E in dates, as in \u200e2026\u200e-\u200e12\u200e-\u200e29
# or \u200eFri\u200e, \u200eMay \u200e01 \u200e20.
_M = "[\u200e\u200f]{0,3}"
_DATE = re.compile(
    rf"{_M}[0-9]{{1,4}}{_M}[-/.]{_M}[0-9]{{1,2}}{_M}[-/.]{_M}[0-9]{{1,4}}{_M}"
    rf"|{_M}[0-9]{{1,2}}{_M}:{_M}[0-9]{{2}}{_M}(?::{_M}[0-9]{{2}}{_M})?(?:\s{_M}[AP]M{_M})?"
    rf"|{_M}(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]{{0,6}}{_M},? {_M}(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    rf"[a-z]{{0,6}}{_M} {_M}[0-9]{{1,2}}{_M},? {_M}[0-9]{{2,4}}{_M}"
    # a telephone number copied from Windows contacts: only digits and signs, so there is nothing to mislead
    "|\u202a[0-9+() -]{3,30}\u202c")
_ANY_DIRECTION = re.compile(f"[{DIRECTION}]")
_RTL_LETTER = re.compile("[" + RTL.replace("\u0590-\u08ff", "\u0590-\u061b\u061d-\u08ff") + "]")


def has_rtl(text):
    return _RTL_LETTER.search(text) is not None


_MARKS = frozenset("\u200e\u200f\u061c")
_NAME_START = re.compile(r"[^\\/\r\n\"'<>|:*?]*$")


def _drawn_the_same(text, m):
    """A mark at the edge of an Arabic name, as in a printer installer someone typed on an Arabic keyboard. It is
    ordinary if the name looks exactly the same without it, in left-to-right and in right-to-left text, and has
    only one file ending. Any mark that moves something is still a trick."""
    name = _NAME_START.search(text, max(0, m.start() - 200), m.start()).group() + m.group()
    used = {ch for ch in name if ch in DIRECTION}
    if not used <= _MARKS or name.count(".") != 1 or "." in name[-1:] or not _RTL_LETTER.search(name):
        return False
    stem, ending = name.split(".")
    if not _RTL_LETTER.search(stem.strip(DIRECTION)[-1:]) or not ending.isascii():
        return False                                    # Latin letters or digits beside the ending can move it
    clean = "".join(ch for ch in name if ch not in _MARKS)
    return all("".join(ch for ch in get_display(name, base_dir=way) if ch not in _MARKS)
               == get_display(clean, base_dir=way) for way in "LR")


def _direction(text):
    """A direction character that is not in a date, in text with no Arabic or Hebrew."""
    if not _ANY_DIRECTION.search(text) or _RTL_LETTER.search(text):
        return None
    return _ANY_DIRECTION.search(_DATE.sub(lambda m: "0" * len(m[0]), text))      # same length, same places


def _swapped(text):
    """Two values side by side with right-to-left letters and no Latin letter between those letters, in a command that
    deletes what is not in the other folder, or what it copied."""
    done, lower = 0, text.lower()
    if "robocopy" not in lower and "rsync" not in lower and "rclone" not in lower:      # much faster than the pattern
        return None
    for command in _COPY.finditer(text):
        if command.start() < done:                      # already looked at, after an earlier command word
            continue
        start, done = command.end(), command.end() + 1000
        if field := _NEXT_FIELD.search(text, start, done):
            done = field.start() + 1                    # with its quote, which closes the last value
        if not _RTL.search(text, start, done) or not _DELETES.search(text, start - 1, done):
            continue
        before = None
        for m in _VALUE.finditer(text, start, done):
            value = m.group()
            if before and _RTL.search(_LATIN.split(value, maxsplit=1)[0]):
                return Span(before.start(), m.end())
            before = m if _RTL.search(_LATIN.split(value)[-1]) else None
    return None


def _fake_domain(text):
    from .domains import find           # here, not at the top: domains.py uses LOOKALIKE from this file
    return find(text)


CHECKS.append(Check("fake-domain", "medium", "Web address that imitates another one",
                    "The name mixes Latin letters with Greek or Cyrillic ones, or uses only letters that look Latin. "
                    "Logs often store it as xn--..., so it looks harmless until it is decoded.",
                    "عنوان ويب يقلّد عنوانًا آخر",
                    "يخلط الاسم حروفًا لاتينية بحروف يونانية أو سيريلية، أو يستخدم حروفًا تشبه اللاتينية فقط. "
                    "تخزّنه السجلات غالبًا بصيغة xn--، فيبدو عاديًا حتى يُفك ترميزه.",
                    "", finder=_fake_domain, plain=True))
BY_ID = {c.id: c for c in CHECKS}
PLAIN = [c for c in CHECKS if c.plain]          # the checks that also run on plain text
# The others that can match text with only English letters. The rest all need a special character.
ENGLISH = [BY_ID["padded-extension"], BY_ID["terminal-codes"], BY_ID["overwritten-line"],
           BY_ID["hidden-in-word"], BY_ID["odd-space"]]


_groups = {}


def for_rare(chars):
    """The checks for a text with these characters from outside the English keyboard. Most checks need one of a few
    special characters. Ordinary Arabic has none of them, so for such text all those checks are left out at once."""
    if not _groups:
        _groups["special"] = frozenset().union(*(c.only_with for c in CHECKS if c.only_with))
        _groups["ordinary"] = [c for c in CHECKS if not c.only_with or c.also]
    return _groups["ordinary"] if _groups["special"].isdisjoint(chars) else CHECKS


def register(checks):
    """Adds a team's own checks (see config.py). Safe to call more than once."""
    _groups.clear()
    for c in checks:
        if c.id not in BY_ID:
            CHECKS.append(c)
            BY_ID[c.id] = c
            if c.plain:
                PLAIN.append(c)
