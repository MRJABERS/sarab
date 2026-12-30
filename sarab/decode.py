"""
Logs often store special characters as codes: %E2%80%AE, \\u202e, \\xe2\\x80\\xae, &#x202E; and others, sometimes
one inside another. This file undoes them step by step and remembers the way, so a finding can show how the
stored text became the text a person sees.

The codes come from an attacker, so the work is limited: at most LAYERS steps after each other, and no more
decoded text than BUDGET allows.
"""
import base64
import re
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

LAYERS = 3                          # %25E2 is %E2 coded again
BRANCHES = 20                       # a line with more coded parts than this gets one layer
BUDGET, TIMES = 1_000_000, 8        # characters of decoded text for one value, or its length this many times
CONTEXT = 120                       # characters shown on each side of a finding

_NAMED = {"amp": "&", "lrm": "\u200e", "rlm": "\u200f", "zwj": "\u200d", "zwnj": "\u200c", "shy": "\u00ad",
          "nobreak": "\u2060", "zerowidthspace": "\u200b", "nbsp": "\u00a0", "lowbar": "_", "period": ".",
          "colon": ":", "sol": "/", "bsol": "\\", "hyphen": "\u2010", "ensp": "\u2002", "emsp": "\u2003",
          "thinsp": "\u2009", "hairsp": "\u200a"}
_N = r"(0x[0-9a-f]{1,6}|[0-9]{1,7})"


def _char(code):
    return chr(code) if code < 0x110000 and not 0xD800 <= code <= 0xDFFF else None


def _url(m):
    return unquote_to_bytes(m[0]).decode("utf-8", "replace")


def _bytes(m):
    return _utf8(bytes.fromhex(m[0].replace("\\x", "")), m[0])


def _utf8(data, stored):
    try:
        return data.decode("utf-8")
    except ValueError:
        return stored


def _octal(m):
    """Git and C programs write other letters as \\342\\200\\213."""
    return _utf8(bytes(int(n, 8) for n in m[0].split("\\")[1:]), m[0])


def _quoted(m):
    """The body of a mail writes them as =E2=80=8B."""
    return _utf8(bytes.fromhex(m[0].replace("=", "")), m[0])


def _units(m):
    """A run of \\uXXXX or %uXXXX. Two of them can be one character; half of such a pair stays as it was."""
    units = "".join(chr(int(u, 16)) for u in re.split(r"[\\%]u", m[0])[1:])
    whole = units.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    return "".join(f"\\u{ord(ch):04x}" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in whole)


def _long(m):
    return _char(int(m[1] or m[2] or m[3], 16)) or m[0]


def _entity(m):
    if m[3]:
        return _NAMED[m[3].lower()]
    return _char(int(m[1], 16) if m[1] else int(m[2])) or m[0]


def _powershell(m):
    n = next(g for g in m.groups() if g).lower()
    code = int(n, 16) if m[1] or n.startswith("0x") else int(n)
    # Scripts write line ends and colours this way all the time, so only characters outside ASCII count.
    return (_char(code) if code >= 0x80 else None) or m[0]


def _mail(m):
    try:
        data = m[3].encode("ascii")
        data = base64.b64decode(data) if m[2] in "Bb" else unquote_to_bytes(
            data.replace(b"%", b"%25").replace(b"_", b" ").replace(b"=", b"%"))
        return data.decode(m[1], "replace")
    except (ValueError, LookupError):
        return m[0]


def _audit_hex(m):
    try:
        return bytes.fromhex(m[1]).decode("utf-8").replace("\x00", " ")
    except ValueError:
        return None


@dataclass(frozen=True)
class Step:
    """One kind of code. alone: each match is a value of its own, and the text around it is left out."""
    name: str
    name_ar: str
    sign: str                       # text without this has no such code: a quick look keeps ordinary text fast
    pattern: re.Pattern
    undo: object
    alone: bool = False
    other: str = ""                 # or this


STEPS = (
    Step("URL code", "ترميز الروابط", "%", re.compile(r"(?:%[0-9A-Fa-f]{2})+"), _url),
    Step("\\x code", "ترميز \\x", "\\x", re.compile(r"(?:\\x[0-9a-fA-F]{2})+"), _bytes),
    Step("\\u code", "ترميز \\u", "u", re.compile(r"(?:\\u[0-9a-fA-F]{4})+|(?:%u[0-9a-fA-F]{4})+"), _units),
    Step("long \\U code", "ترميز \\U الطويل", "\\", re.compile(
        r"\\U([0-9a-fA-F]{8})|\\[ux]\{([0-9a-fA-F]{1,6})\}|\\N\{U\+([0-9a-fA-F]{4,6})\}"), _long),
    Step("octal code", "ترميز ثماني", "\\", re.compile(r"(?:\\[23][0-7]{2}){2,}"), _octal),
    Step("mail bytes", "بايتات البريد", "=", re.compile(r"(?:=[89A-F][0-9A-F]){2,}"), _quoted),
    Step("<U+> code", "ترميز <U+>", "<U+", re.compile(r"<U\+([0-9A-Fa-f]{4,6})>"),
         lambda m: _char(int(m[1], 16)) or m[0]),
    Step("HTML code", "ترميز HTML", "&", re.compile(
        r"&(?:#x([0-9a-f]{2,6})|#([0-9]{2,7})|(" + "|".join(sorted(_NAMED, key=len, reverse=True)) + "));?", re.I),
        _entity),
    Step("PowerShell code", "ترميز PowerShell", "[", re.compile(
        rf"`u\{{([0-9a-f]{{1,6}})\}}|[\"'] ?\+ ?\(?\[char\]\(?{_N}\)?\)?(?: ?\+ ?[\"'])?"
        rf"|\$\(\[char\]\(?{_N}\)?\)", re.I),
        _powershell, other="`"),
    Step("escape sign", "علامة هروب", "^", re.compile(r"(?<=\w)[\^`](?=\w)"), lambda m: "", other="`"),
    Step("mail code", "ترميز البريد", "=?", re.compile(
        r"=\?([A-Za-z0-9-]{2,20})\?([BbQq])\?([^?\s]{1,1000})\?=(?:\s{1,3}(?==\?))?"), _mail),
    Step("audit hex", "ترميز auditd", "=", re.compile(
        r"\b(?:proctitle|name|exe|comm|cwd|cmd|a\d+)=((?:[0-9A-F]{2}){4,})\b"), _audit_hex, alone=True),
)
_AUDIT_ARG = re.compile(r"\ba\d+=(?:\"([^\"]*)\"|([0-9A-F]{2,})(?=\s|$))")
JOINED = "joined command"           # auditd splits one command into a0= a1= a2=
JOINED_AR = "أمر مجمّع"
NAMES_AR = {s.name: s.name_ar for s in STEPS} | {JOINED: JOINED_AR, "stored": "المخزّن",
                                                    "hidden characters": "رموز مخفية"}
_CODED = re.compile(r"[%=&^`]|\\[uUxN23]|<U\+|\[[cC][hH]")


def coded(text):
    """False if the text has nothing to undo."""
    return _CODED.search(text) is not None


def _audit_value(quoted, hexed):
    value = quoted
    if value is None:
        try:
            value = bytes.fromhex(hexed).decode("utf-8")
        except ValueError:                              # an ordinary number, or not text
            value = hexed
    return f'"{value}"' if " " in value else value      # so one name with a space is not read as two


def _joined(text):
    return " ".join(_audit_value(*m.groups()) for m in _AUDIT_ARG.finditer(text)) if "type=EXECVE" in text else ""


def _once(text):
    """(decoded text, (step name, place)) for every code in the text."""
    for step in STEPS:
        if step.sign not in text and (not step.other or step.other not in text):
            continue
        if step.alone:
            for m in step.pattern.finditer(text):
                plain = step.undo(m)
                if plain is not None:
                    yield plain, (step.name, m.start())
            continue
        plain = step.pattern.sub(step.undo, text)
        if plain != text:
            yield plain, (step.name, None)
    command = _joined(text)
    if command:
        yield command, (JOINED, None)


def decodings(text):
    """(decoded text, way) for other forms of the same text. The way can be given to history()."""
    seen, layer, left = {text}, [(text, ())], max(BUDGET, TIMES * len(text))
    for _ in range(LAYERS):
        new = []
        for version, way in layer:
            for plain, step in _once(version):
                if plain not in seen:
                    left -= len(plain)
                    if left < 0:
                        return
                    seen.add(plain)
                    new.append((plain, (*way, step)))
                    yield new[-1]
        layer = new if len(new) <= BRANCHES else []


def around(text, start, end):
    a, b = max(0, start - CONTEXT), min(len(text), end + CONTEXT)
    return ("…" if a else "") + text[a:b] + ("…" if b < len(text) else "")


def _redo(text, step_name, place):
    """The decoded text again, and for each changed part (start, end, start before, end before)."""
    if step_name == JOINED:
        plain = _joined(text)
        return plain, [(0, len(plain), 0, len(text))]
    step = next(s for s in STEPS if s.name == step_name)
    if step.alone:
        m = step.pattern.search(text, place)
        plain = step.undo(m)
        return plain, [(0, len(plain), m.start(1), m.end(1))]
    out, spans, size, last = [], [], 0, 0
    for m in step.pattern.finditer(text):
        plain = step.undo(m)
        out += [text[last:m.start()], plain]
        size += m.start() - last
        spans.append((size, size + len(plain), m.start(), m.end()))
        size, last = size + len(plain), m.end()
    return "".join(out) + text[last:], spans


def _back(spans, place, end):
    """Where a place in the decoded text was before the step."""
    shift = 0
    for start, stop, before, before_end in spans:
        if place < start or place == start and end:
            break
        if place < stop or place == stop and end:
            return before_end if end else before
        shift = before_end - stop
    return place + shift


def history(text, way, start, end):
    """How the stored text became the text with the finding at start:end, as [(name, text)]: first what is
    stored, then the text after each step. Every text is cut to the part around the finding."""
    versions = [text]
    maps = []
    for step in way:
        plain, spans = _redo(versions[-1], *step)
        versions.append(plain)
        maps.append(spans)
    out = []
    for i in range(len(way), -1, -1):
        out.append(("stored" if i == 0 else way[i - 1][0], around(versions[i], start, end)))
        if i:
            start, end = _back(maps[i - 1], start, False), _back(maps[i - 1], end, True)
    return out[::-1]
