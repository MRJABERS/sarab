"""
Finds disguised text by what it does, not by a list of known tricks.

Every text trick has the same goal: a person or a program reads one thing, and a search or rule sees
another. So Sarab reduces each unusual word to what it looks like, using Unicode's list of lookalike
characters and the list of characters that Windows itself turns into normal ones. Then it asks:

- Is the word pretending to be a known program? Then any character is suspicious, even one Sarab has
  never seen, because the rest of the name gives it away.
- Is there a character that takes no space, or that looks like a normal letter, dash, slash or space, in
  a place where no language uses it?

Letters people really write (é, ł, ø, Arabic next to Latin, Japanese next to Latin) stay quiet.
"""
import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from .display import BLANK, DIRECTION, HIDDEN, rare

# Names an attacker gains from hiding. The second list holds ordinary words, so those need .exe.
TOOLS = """powershell mimikatz certutil rundll32 regsvr32 bitsadmin wscript cscript mshta schtasks vssadmin wevtutil
bcdedit wbadmin msbuild installutil psexec psexesvc procdump netcat cobaltstrike meterpreter metasploit msfvenom
msfconsole sqlmap nikto gobuster rubeus sharphound bloodhound lazagne ntdsutil whoami systeminfo tasklist taskkill
ipconfig nltest robocopy svchost lsass winlogon csrss wininit lsadump sekurlsa logonpasswords encodedcommand
downloadstring frombase64string passwd sudoers dsquery adfind wmiexec impacket systemctl crontab netsh dllhost
taskhostw conhost spoolsv ntoskrnl anydesk teamviewer""".split()
PROGRAMS = """cmd net net1 sc reg at wmic curl services smss explorer notepad find expand route teams onedrive chrome
firefox msedge winword excel outlook python pwsh ssh ftp nc nmap hydra userinit logonui""".split()
SYSTEM = """svchost lsass explorer services csrss winlogon wininit smss spoolsv dllhost taskhostw conhost rundll32
powershell certutil regsvr32 wscript cscript chrome msedge firefox outlook""".split()

# Letters that look like an ASCII one, but that real languages write next to ordinary letters.
_WRITTEN = set("ÆæÐðĐđĦħıŁłØøŒœßŦŧƁƂƑƒƗƟǤǥɡɣɩʋƖƲƔʏªº²³¹εƐɛꞌʼǀǁǂǃ")
_CJK = "\u1100-\u11ff\u2e80-\u30ff\u3100-\u9fff\ua000-\ua4cf\uac00-\ud7af\uf900-\ufaff"
_IS_CJK = re.compile(f"[{_CJK}]")
_HAS_CJK = re.compile("[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
_WORDS = re.compile(r"[^ \t\r\n\"'<>|,;()\[\]{}=\\/.:@&*?!#%^~`+$]{3,80}(?:\.exe)?", re.I)
_ADMIN = "reg|schtasks|certutil|wmic|sc|net1?|bitsadmin|mshta|rundll32|regsvr32|vssadmin|wevtutil|nltest|whoami|ssh|nc"
_COMMAND = re.compile(rf"(?i)\b(?:powershell|pwsh|cmd|{_ADMIN})\b|\.(?:exe|com|bat|cmd|ps1|dll|sh|py)(?![A-Za-z0-9])")
_ONLY_OTHER = re.compile("[\u0590-\u08ff\u0900-\u0dff\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]+")   # no lookalikes here
# a disguised name has the two side by side
_MIXED = re.compile("[A-Za-z0-9_-][^\x00-\x7f]|[^\x00-\x7f][A-Za-z0-9_-]")
_TOUCHES = re.compile("[A-Za-z][^\x00-\x7f]")
_EDGES = re.compile(r"^[-_]+|[-_]+$")
_INVISIBLE = frozenset(HIDDEN + BLANK + DIRECTION)
_SPACES = frozenset(chr(c) for c in range(0xA0, 0x3001) if unicodedata.category(chr(c))[0] == "Z") | set("\x85\x0b\x0c")
_TOOL_SET, _PROGRAM_SET, _BY_LENGTH = frozenset(TOOLS), frozenset(PROGRAMS), {}
for _name in TOOLS:
    _BY_LENGTH.setdefault(len(_name), []).append(_name)


@lru_cache(maxsize=1)
def table():
    """{character: the ASCII character it looks like or is turned into}"""
    data = json.loads(Path(__file__).with_name("lookalikes.json").read_text("ascii"))
    out = {}
    for part in ("becomes", "looks"):                   # looks wins: it is what a person sees
        for plain, chars in data[part].items():
            out.update(dict.fromkeys(chars, plain))
    return out


@lru_cache(maxsize=20_000)
def base(ch):
    """What one character looks like: ASCII, "" for nothing visible, or "\\0" for something else."""
    if ch.isascii():
        return "" if ch in _INVISIBLE else ch
    if ch in _INVISIBLE or 0xE0000 <= ord(ch) <= 0xE0FFF or unicodedata.category(ch) in ("Mn", "Me"):
        return ""
    if drawn := _SMALL.fullmatch(unicodedata.name(ch, "")):
        return (drawn[1] or drawn[2]).lower()
    plain = table().get(ch) or "".join(c for c in unicodedata.normalize("NFKD", ch)
                                       if unicodedata.category(c) != "Mn")
    return plain if len(plain) == 1 and plain.isascii() else table().get(plain, "\0")


_SMALL = re.compile(r"LATIN LETTER SMALL CAPITAL ([A-Z])"
                    r"|NEGATIVE (?:SQUARED|CIRCLED) LATIN CAPITAL LETTER ([A-Z])")
_BRANDS = frozenset("""google microsoft office outlook onedrive sharepoint apple icloud amazon paypal facebook instagram
whatsapp telegram linkedin netflix dropbox adobe docusign github binance coinbase twitter snapchat tiktok yahoo aramex
chase citibank mastercard""".split())


def brand(label):
    """The well-known name that a part of a web address shows with accents or other letters, or None."""
    looks = "".join(map(base, label)).lower()
    return looks if looks in _BRANDS and not label.isascii() else None


def _class(chars):
    return "[" + "".join(re.escape(c) for c in sorted(chars)) + "]"


def _letter_sets():
    """near: suspicious next to a Latin letter. inside: only between two. fancy: a whole word of them."""
    near, inside, fancy = set(), set(), set()
    odd = ("SUPERSCRIPT", "SUBSCRIPT", "ARABIC-INDIC", "EXTENDED ARABIC", "BOX", "VULGAR", "INFINITY", "INVERSE")
    parts = ((0x1D00, 0x1D23), (0x2100, 0x2E80), (0xA4D0, 0xAC00), (0xF900, 0x1F200))
    styles = {chr(c) for part in parts for c in range(*part)}
    for ch in {c for c, plain in table().items() if plain.isalnum()} | styles:      # the gaps are CJK and private use
        kind = unicodedata.category(ch)
        if kind[0] not in "LNS":
            continue
        plain, name = unicodedata.normalize("NFKC", ch), unicodedata.name(ch, "")
        styled = len(plain) == 1 and plain.isascii() and plain.isalnum() and not name.startswith("DIGIT")
        accent = name.startswith(("LATIN", "GREEK", "CYRILLIC")) and " WITH " in name and not styled
        if (accent or _IS_CJK.match(ch) or ch in _WRITTEN or "\uff01" <= ch <= "\uff5e"
                or name.startswith(odd) or not (styled or ch in table() or _SMALL.fullmatch(name))):
            continue
        # U+2113 is a common sign for litre
        if styled and kind != "Lm" and ch != "\u2113" or _SMALL.fullmatch(name):
            fancy.add(ch)
        if styled and ch in fancy and kind[0] in "LN" or name.startswith(("LATIN", "CHEROKEE", "LISU", "COPTIC")):
            near.add(ch)
        else:
            inside.add(ch)
    return near, inside, fancy


@lru_cache(maxsize=1)
def _sets():
    """The groups of characters the patterns are made of."""
    near, inside, fancy = _letter_sets()
    not_signs = "\u00a6\u2026\u2195\u21a8\u2030\u2550\u2261\u2264\u2265\u20a9"
    signs = {c for c, plain in table().items() if plain in "/\\.:@|&;=%" and c not in not_signs
             and not _IS_CJK.match(c) and not "\uff01" <= c <= "\uff5e" and unicodedata.category(c)[0] in "PSL"}
    dashes = {c for c, plain in table().items() if plain == "-" and not "\u2500" <= c <= "\u25ff"
              and unicodedata.category(c) in ("Pd", "Sm", "So", "Po", "Sk")}
    dashes |= {chr(c) for c in range(0xA0, 0xFF00) if unicodedata.category(chr(c)) == "Pd"} - {"\u30a0"}
    marks = {chr(c) for c in range(0x483, 0x1F000) if unicodedata.category(chr(c)) in ("Mn", "Me")}
    marks |= {chr(c) for c in range(0x334, 0x339)}                          # lines drawn through a letter
    marks -= _INVISIBLE | {chr(c) for c in range(0x1DC0, 0x1E00)}           # accents used by some languages
    return {k: frozenset(v) for k, v in {"near": near, "inside": inside, "fancy": fancy, "signs": signs,
                                         "dashes": dashes, "marks": marks}.items()}


_DOTS = "[\u2024\u3002\uff61]"                                # wide digits and dots have their own check
_RAISED = ((0xB2, 0xBA), (0x2070, 0x208A), (0x2460, 0x249C), (0x1D7CE, 0x1D800), (0x1FBF0, 0x1FBFA))
_DIGIT_SIGNS = frozenset(ch for part in _RAISED for ch in map(chr, range(*part))
                         if unicodedata.digit(ch, None) is not None)
_DIGITS = _class(_DIGIT_SIGNS)
_ADDRESS = _DIGIT_SIGNS | frozenset("\u2024\u3002\uff61")


@lru_cache(maxsize=1)
def patterns():
    """The search patterns, built from the tables the first time they are needed."""
    near, inside, fancy, signs, dashes, marks = (
        _sets()[k] for k in ("near", "inside", "fancy", "signs", "dashes", "marks"))
    n, d, s, m = map(_class, (near, dashes, signs, marks))
    rare = _class(_SPACES - set("\u00a0\u202f\u3000"))
    return {
        "letters": re.compile(f"[A-Za-z]{n}|{n}[A-Za-z]|{_class(fancy)}{{3}}"),
        "between": re.compile(f"[A-Za-z]{_class(near | inside)}{{1,20}}[A-Za-z]"),
        "marks": re.compile(rf"[A-Za-z0-9]{m}{{1,20}}[A-Za-z0-9./\\_:@=+-]"),
        "signs": re.compile(rf"[A-Za-z]{s}{{1,3}}[A-Za-z0-9]|[A-Za-z0-9]{s}{{1,3}}[A-Za-z]"
                            "|[A-Za-z]:[\u00a5\u20a9][A-Za-z]|\u2025[\\\\/]"),
        # programs turn these into 10.0.0.1: other dots between the numbers, or a number in raised or styled digits
        "address": re.compile(f"(?<![0-9])[0-9]{{1,3}}(?:{_DOTS}[0-9]{{1,3}}){{3}}(?![0-9])"
                              f"|://[A-Za-z0-9.-]{{1,60}}{_DOTS}[A-Za-z0-9]"
                              rf"|(?<![\w.])(?=[0-9.]{{0,14}}(?:\A|(?<=[/.\s@])){_DIGITS})"
                              rf"(?:(?:[0-9]{{1,3}}|{_DIGITS}{{1,3}})\.){{3}}"
                              rf"(?:[0-9]{{1,3}}|{_DIGITS}{{1,3}})(?![\w.])"),
        "option": re.compile(rf"\s(?:{d}{{1,2}}|{s})[A-Za-z]"),
        # U+00A0 and U+202F are normal in French text and in times, so they only count in a command
        "space": re.compile(rf"[A-Za-z]{rare}{{1,20}}[A-Za-z/-]"),
        "net space": re.compile(rf"(?i)\bnet1?{_class(_SPACES)}{{1,20}}(?:user|use|localgroup|group|share|view|start|"
                                r"stop|accounts|session)\b"),
        "command space": re.compile(rf"(?i)(?:\.(?:exe|com|bat|cmd|ps1|sh|py)[\"']?|\b(?:powershell|pwsh|cmd|{_ADMIN}|"
                                    rf"curl|wget|bash|sudo)){_class(_SPACES | set(BLANK))}{{1,20}}[^\s]"
                                    rf"|{_class(_SPACES)}[-/][A-Za-z]{{1,30}}(?![A-Za-z])"),
    }


@lru_cache(maxsize=1)
def unusual():
    """Characters that look like a normal letter or sign but have no everyday use. Sarab spells them out."""
    sets = _sets()
    return (sets["near"] | sets["fancy"] | sets["signs"]) & table().keys()


class _Found:
    """Behaves like a regex match for the scanner. note: what to add to the text shown."""
    def __init__(self, start, end, note):
        self.start, self.end, self.note = lambda: start, lambda: end, note


def _known(word):
    """The known name this word imitates, or None. \\0 in the word stands for a character nobody can place."""
    word = _EDGES.sub("", word)
    exe = word.endswith(".exe")
    name = word[:-4] if exe else word
    if name in _TOOL_SET or exe and name in _PROGRAM_SET:
        return name
    if "\0" not in name or name.count("\0") > 3 or len(name) < 5:
        return None
    if name.strip("\0") == name and name.replace("\0", "") in _TOOL_SET:     # put in between
        return name.replace("\0", "")
    if name.count("\0") == 1 and len(name) >= 6:                             # put in place of a letter
        a, b = name.split("\0")
        for known in _BY_LENGTH.get(len(name), ()):
            if known.startswith(a) and known.endswith(b):
                return known
    return None


# Windows \System32: with a space at the end, a folder that anyone can make passes for the real one. This is a known
# way to start a program as administrator without the question on the screen.
# After a normal space only a \ counts, as many as before the name: in "C:\Windows /quiet" an option follows, and in
# "C:\Windows \\server" another path.
_FOLDER = re.compile(r"(?i)(\\{1,2})(Windows|System32|SysWOW64) {1,20}\1(?=\w)"
                     r"|[\\/](Windows|System32|SysWOW64|Program Files(?: \(x86\))?|ProgramData|Users|Microsoft)"
                     rf"{_class(_SPACES | set(BLANK))}{{1,20}}[\\/]")
_GAPS = _SPACES | set(BLANK)
_FOLDER_END = re.compile(rf"[ {''.join(sorted(_SPACES))}{BLANK}][\\/]")


def _folder(text):
    if (" \\" in text or not text.isascii() and not _GAPS.isdisjoint(rare(text))) and _FOLDER_END.search(text):
        m = _FOLDER.search(text)
        if m:
            return _Found(m.start(), m.end(), f" (looks like the {m[2] or m[3]} folder)")
    return None


def imitates(text):
    """A word that looks like a known program but is stored differently."""
    if m := _folder(text):
        return m
    if not text.isascii() and (_MIXED.search(text) or not _ONLY_OTHER.fullmatch("".join(rare(text)))):
        for m in _WORDS.finditer(text):
            word = m.group()
            if word.isascii() or _ONLY_OTHER.fullmatch(word):
                continue
            looks = "".join(map(base, word)).lower()
            other = "".join(c if c.isascii() else "\0" if base(c) else "" for c in word).lower()
            name = _known(looks) or _known(other)
            if name:
                return _Found(m.start(), m.end(), f" (looks like {name})")
    return _swapped_digit(text)


_REAL = frozenset(TOOLS + PROGRAMS + SYSTEM)
_KEYS = str.maketrans("0135i", "olesl")
_LOOKS_SYSTEM = {name.translate(_KEYS): name for name in SYSTEM}
for _name in SYSTEM:                                    # scvhost.exe: two letters next to each other swapped
    for _i in range(1, len(_name) - 1 if len(_name) > 4 else 0):
        _swapped = _name[:_i] + _name[_i + 1] + _name[_i] + _name[_i + 2:]
        _LOOKS_SYSTEM.setdefault(_swapped.translate(_KEYS), _name)


def _swapped_digit(text):
    """svch0st.exe, Isass.exe (capital i), srnss.exe, scvhost.exe: ordinary letters, so this runs on all text."""
    if "exe" not in text and "EXE" not in text and "Exe" not in text:
        return None
    end = -1
    lower = text.lower()
    while (end := lower.find(".exe", end + 1)) > 0:
        name = _NAME_END.search(lower, max(0, end - 14), end).group()
        real = _system_name(name)
        if real and len(text) == len(lower) and not lower[end + 4:end + 5].isalnum():
            return _Found(end - len(name), end + 4, f" (looks like {real})")
    return None


_NAME_END = re.compile(r"[\w.-]*\Z")


@lru_cache(maxsize=4096)
def _system_name(name):
    """The Windows program that a name of at most 14 characters imitates, or None. The same names come back a lot."""
    if name in _REAL or not name.isascii():
        return None
    looks = name.translate(_KEYS)
    return _LOOKS_SYSTEM.get(looks) or _LOOKS_SYSTEM.get(looks.replace("rn", "m").replace("vv", "w"))


@lru_cache(maxsize=1)
def triggers():
    """For each pattern: the characters it needs. Looking for one of them first keeps ordinary text fast."""
    sets = _sets()
    return {"letters": sets["near"] | sets["fancy"], "between": sets["near"] | sets["inside"], "marks": sets["marks"],
            "signs": sets["signs"] | {"\u00a5", "\u20a9", "\u2025"}, "option": sets["dashes"] | sets["signs"]}


def _without(kind, text):
    return triggers()[kind].isdisjoint(rare(text))


def letters(text):
    for kind in ("letters", "between"):
        skip = _without(kind, text) or kind == "between" and not _TOUCHES.search(text)
        m = None if skip else patterns()[kind].search(text)
        if m:
            return m
    return None


def marks(text):
    return None if _without("marks", text) else patterns()["marks"].search(text)


def signs(text):
    if not _ADDRESS.isdisjoint(rare(text)) and not _HAS_CJK.search(text):
        m = patterns()["address"].search(text)
        if m:
            return m
    m = None if _without("signs", text) else patterns()["signs"].search(text)
    if m and not _HAS_CJK.search(text):
        return m
    m = None if _without("option", text) else patterns()["option"].search(text)
    return m if m and _COMMAND.search(text) else None


def spaces(text):
    if _SPACES.isdisjoint(rare(text)) and frozenset(BLANK).isdisjoint(rare(text)):
        return None
    m = patterns()["space"].search(text) or patterns()["net space"].search(text)
    if m:
        return m
    m = patterns()["command space"].search(text)
    return m if m and _COMMAND.search(text) else None
