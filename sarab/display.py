"""What a person sees on screen, next to what is really stored in the log."""
import re
import unicodedata
from functools import lru_cache

from bidi import get_display

# Characters that change text direction, or take no space on screen.
DIRECTION = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
def _ranges(*pairs):
    return "".join(chr(c) for a, b in pairs for c in range(a, b + 1))


# Everything Unicode says a program should draw as nothing, except the tags (they have their own check),
# and the control codes that are not a line end, a tab or used by the terminal check.
HIDDEN = "\u00ad\u200b\u200c\u200d\u2060\ufeff" + _ranges(
    (0x34F, 0x34F), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x2061, 0x2065), (0x206A, 0x206F), (0xFE00, 0xFE0F),
    (0xFFF0, 0xFFFB), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0100, 0xE01EF),
    (0x01, 0x07), (0x0E, 0x1A), (0x1C, 0x1F), (0x7F, 0x84), (0x86, 0x9A), (0x9C, 0x9F))
BLANK = "\u3164\u2800\uffa0\u115f\u1160"                     # look like empty space but are not spaces
_ERASED = re.compile(r".*\x1b\[[0-3]?K\r|.*\x1b\[2J(\x1b\[H)?", re.S)
_BROKEN = re.compile("[\ud800-\udfff]")
_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def on_screen(text):
    """The order a viewer that supports Arabic draws the text in, left to right.
    Uses the standard Unicode rules, then drops the characters nobody can see."""
    return _seen(get_display(_on_paper(text), base_dir="L"))


def _on_paper(text):
    text = _ESCAPE.sub("", _ERASED.sub("", text))            # a terminal obeys these codes
    return _BROKEN.sub("\ufffd", text)                       # half of a broken emoji: the drawing code refuses it


def _seen(text):
    return "".join(ch for ch in text if ch not in _UNSEEN and not _is_tag(ch))


def moved(text):
    """The places in on_screen(text) that show another character than the stored order has there."""
    stored = _seen(_on_paper(text))
    return [i for i, ch in enumerate(on_screen(text)) if i >= len(stored) or stored[i] != ch]


def cells(text, most=200):
    """Every character with its code, for a comparison: ([as stored], [as drawn]), each a list of
    (character or "" if it draws nothing, code, marked). Marked means special, or drawn in another place."""
    def cell(ch, marked):
        draws_nothing = ch in _SPELLED_OUT or _is_tag(ch) or unicodedata.category(ch)[0] in "CZ"
        return "" if draws_nothing else ch, f"{ord(ch):04X}", marked
    text = text[:most]
    places = set(moved(text))
    return ([cell(ch, is_special(ch)) for ch in text],
            [cell(ch, i in places) for i, ch in enumerate(on_screen(text))])


def _is_tag(ch):
    return 0xE0000 <= ord(ch) <= 0xE007F


_UNSEEN = frozenset(DIRECTION + HIDDEN)
_SPELLED_OUT = _UNSEEN | frozenset(BLANK)


_ORDINARY = re.compile("[ -~]+")


@lru_cache(maxsize=2)
def rare(text):
    """The characters of the text that are not on an English keyboard, each once. Checks look here first,
    which is much faster than looking through the whole text for each of them."""
    return frozenset(_ORDINARY.sub("", text))


def is_special(ch):
    """Characters that are easy to miss or can control the screen, so they get spelled out."""
    if " " <= ch <= "~":
        return False
    return (ch in _SPELLED_OUT or _is_tag(ch) or ch == "\u0640"
            or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zs", "Zl", "Zp")
            or ch.isdigit()                                 # Arabic, Persian, wide digits
            or "\uff01" <= ch <= "\uff5e" or ch in "\u2013\u2014\u2015"
            or "\u0370" <= ch <= "\u052f"                   # Greek and Cyrillic lookalikes
            or ch in _imitators())


@lru_cache(maxsize=1)
def _imitators():
    """Characters that look like normal letters or signs, apart from those people write every day."""
    from .disguise import unusual                       # here, not at the top: disguise.py uses this file
    return unusual()


def reveal(text):
    """The stored text with every easy-to-miss character spelled out, e.g. [U+202E].
    Safe to print: codes that control a terminal are spelled out too."""
    return "".join(f"[U+{ord(ch):04X}]" if is_special(ch) else ch for ch in text)


def specials(text):
    """Names of the easy-to-miss characters, each once, in order."""
    seen = dict.fromkeys(ch for ch in text if is_special(ch))
    return [f"U+{ord(ch):04X} {unicodedata.name(ch, 'CONTROL CHARACTER')}" for ch in seen]


# Letters written from right to left. The page has the same list in inOrder().
_RIGHT_TO_LEFT = "\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc\U00010800-\U00010fff\U0001e800-\U0001efff"
_PARTS = re.compile(rf"([ \\/]+|[{_RIGHT_TO_LEFT}]+)")


def pieces(text):
    """The stored text cut into [text, special?] pieces, in its real order. Drawing each piece
    separately keeps Arabic readable, but it can no longer move its neighbours around: the
    ending of an Arabic file name stays after the name."""
    out = []
    for part in _PARTS.split(text):
        run = ""
        for ch in part:
            if is_special(ch):
                if run:
                    out.append([run, False])
                    run = ""
                out.append([f"U+{ord(ch):04X}", True])
            else:
                run += ch
        if run:
            out.append([run, False])
    return out
