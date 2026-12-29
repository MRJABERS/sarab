"""
Fake web addresses. A browser shows an international domain name in its real letters, but logs, DNS
servers and proxies store it as punycode (xn--...). An attacker registers a name that looks like a
known one: аррӏе.com is written with Cyrillic letters and is stored as xn--80ak6aa92e.com.

Names in xn-- form are checked wherever they are. Names written in real letters are checked after ://
or when they are the whole field, such as a DNS query.

A name is suspicious when one part of it mixes Latin letters with Greek or Cyrillic ones, or is made
only of Greek or Cyrillic letters that look Latin. Real Arabic, Russian or Greek names stay quiet,
because they use letters that do not imitate Latin ones.
"""
import re
import unicodedata
from dataclasses import dataclass

from .checks import LOOKALIKE, PROGRAM

# A host name: up to 10 labels of up to 63 characters, with a top-level part. Limits keep it fast.
_HOST = re.compile(r"(?<![\w.-])(?:[\w-]{1,63}\.){1,10}[A-Za-z\u00c0-\uffff][\w-]{1,62}(?![\w-])")
_LOOKS_LATIN = set(LOOKALIKE)
_PROGRAM = re.compile(PROGRAM + "$", re.I)


@dataclass(frozen=True)
class Span:
    """Behaves like a regex match for the scanner, with what the name really reads as."""
    a: int
    b: int
    note: str

    def start(self):
        return self.a

    def end(self):
        return self.b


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


def _fake(label):
    letters = [ch for ch in label if ch.isalpha()]
    scripts = {_script(ch) for ch in letters} - {None}
    if "latin" in scripts and scripts & {"greek", "cyrillic"}:
        return True
    return bool(letters) and scripts <= {"greek", "cyrillic"} and all(ch in _LOOKS_LATIN for ch in letters)


def find(text):
    """The first fake-looking host name in the text, as a Span, or None."""
    if "xn--" not in text.lower() and text.isascii():
        return None
    for m in _HOST.finditer(text):
        host = m.group()
        punycode = "xn--" in host.lower()
        # Written in real letters, a name only counts as a web address after :// or as the whole field,
        # so a file such as p\u043ewershell.exe is left to the lookalike-letters check.
        program = _PROGRAM.search(host) and not host.lower().endswith(".com")    # .com is a web address here
        if not punycode and (program or not (text[max(0, m.start() - 3):m.start()] == "://"
                                                           or text.strip() == host)):
            continue
        labels = [_decode(label) for label in host.split(".")]
        if None in labels:
            continue
        if any(_fake(label) for label in labels):
            shown = ".".join(labels)
            return Span(m.start(), m.end(), "" if shown == host else f" (reads as {shown})")
    return None
