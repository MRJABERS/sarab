"""
Fake web addresses. A browser shows an international domain name in its real letters, but logs, DNS
servers and proxies store it as punycode (xn--...). An attacker registers a name that looks like a
known one: аррӏе.com is written with Cyrillic letters and is stored as xn--80ak6aa92e.com.

Names in xn-- form are checked wherever they are. Names written in real letters are checked after ://
or when they are the whole field, such as a DNS query.

A name is suspicious when it shows a well-known name with accents, such as microsoft with a dot under
its last o, when one part of it mixes Latin letters with Greek or Cyrillic ones, or is made
only of Greek or Cyrillic letters that look Latin. Real Arabic, Russian or Greek names stay quiet,
because they use letters that do not imitate Latin ones.
"""
import re
import unicodedata

from .checks import INVISIBLE, LOOKALIKE, PROGRAM, Span
from .disguise import brand, letters

# A host name: up to 10 labels of up to 63 characters, with a top-level part. Limits keep it fast.
_HOST = re.compile(r"(?<![\w.-])(?:[\w-]{1,63}\.){1,10}[A-Za-z\u00c0-\uffff][\w-]{1,62}(?![\w-])")
_LOOKS_LATIN = set(LOOKALIKE)
_PROGRAM = re.compile(PROGRAM + "$", re.I)


def _script(ch):
    if ch.isascii():
        return "latin" if ch.isalpha() else None
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "GREEK", "CYRILLIC"):
        if name.startswith(script):
            return script.lower()
    return "other"


def _decode(label):
    if label[:4].lower() != "xn--":
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None


def _fake(label, coded):
    if brand(label) or coded and not INVISIBLE.isdisjoint(label):       # g\u1ecd\u1ecdgle, or a hidden character
        return True
    if coded and letters(label):                        # xn-- with a letter no language uses, such as U+0251 for a
        return True
    alphabetic = [ch for ch in label if ch.isalpha()]
    scripts = {_script(ch) for ch in alphabetic} - {None}
    if "latin" in scripts and scripts & {"greek", "cyrillic"}:
        return True
    return bool(alphabetic) and scripts <= {"greek", "cyrillic"} and all(ch in _LOOKS_LATIN for ch in alphabetic)


def find(text):
    """The first fake-looking host name in the text, as a Span, or None."""
    # Without xn-- a name only counts after :// or as the whole field, and a name holds no space.
    if "xn--" not in text.lower() and (text.isascii() or "://" not in text and " " in text.strip()):
        return None
    for m in _HOST.finditer(text):
        host = m.group()
        punycode = "xn--" in host.lower()
        # Written in real letters, a name only counts as a web address after :// or as the whole field,
        # so a file such as p\u043ewershell.exe is left to the lookalike-letters check. Some endings are
        # both (.com, .sh, .pl): after :// it is always an address.
        address = text[max(0, m.start() - 3):m.start()] == "://"
        program = _PROGRAM.search(host) and not host.lower().endswith(".com")
        if not punycode and not address and (program or text.strip() != host):
            continue
        labels = [_decode(label) for label in host.split(".")]
        if None in labels:
            continue
        if any(_fake(label, plain != label) for label, plain in zip(labels, host.split("."), strict=True)):
            shown = ".".join(labels)
            return Span(m.start(), m.end(), "" if shown == host else f" (reads as {shown})")
    return None
