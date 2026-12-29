"""What a person sees on screen, next to what is really stored in the log."""
import re
import unicodedata

from bidi import get_display

# Characters that change text direction, or take no space on screen.
DIRECTION = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
HIDDEN = "\u00ad\u200b\u200c\u200d\u2060\ufeff"
BLANK = "\u3164\u2800\uffa0\u115f\u1160"                     # look like empty space but are not spaces
_ERASED = re.compile(r".*\x1b\[[0-3]?K\r|.*\x1b\[2J(\x1b\[H)?", re.S)
_BROKEN = re.compile("[\ud800-\udfff]")
_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def on_screen(text):
    """The order a viewer that supports Arabic draws the text in, left to right.
    Uses the standard Unicode rules, then drops the characters nobody can see."""
    text = _ESCAPE.sub("", _ERASED.sub("", text))            # a terminal obeys these codes
    text = _BROKEN.sub("\ufffd", text)                       # half of a broken emoji: the drawing code refuses it
    shown = get_display(text, base_dir="L")
    return "".join(ch for ch in shown if ch not in DIRECTION + HIDDEN and not _is_tag(ch))


def _is_tag(ch):
    return 0xE0000 <= ord(ch) <= 0xE007F


def is_special(ch):
    """Characters that are easy to miss or can control the screen, so they get spelled out."""
    if " " <= ch <= "~":
        return False
    return (ch in DIRECTION + HIDDEN + BLANK or _is_tag(ch) or ch == "\u0640"
            or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zs", "Zl", "Zp")
            or ch.isdigit()                                 # Arabic, Persian, wide digits
            or "\uff01" <= ch <= "\uff5e" or ch in "\u2013\u2014\u2015"
            or "\u0370" <= ch <= "\u052f")                  # Greek and Cyrillic lookalikes


def reveal(text):
    """The stored text with every easy-to-miss character spelled out, e.g. [U+202E].
    Safe to print: codes that control a terminal are spelled out too."""
    return "".join(f"[U+{ord(ch):04X}]" if is_special(ch) else ch for ch in text)


def specials(text):
    """Names of the easy-to-miss characters, each once, in order."""
    seen = dict.fromkeys(ch for ch in text if is_special(ch))
    return [f"U+{ord(ch):04X} {unicodedata.name(ch, 'CONTROL CHARACTER')}" for ch in seen]


def pieces(text):
    """The stored text cut into [text, special?] pieces, in its real order. Drawing each piece
    separately keeps Arabic readable, but it can no longer move its neighbours around."""
    out = []
    for part in re.split(r"([ \\/]+)", text):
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
