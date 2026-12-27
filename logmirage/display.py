"""What a person sees on screen, next to what is really stored in the log."""
import unicodedata

from bidi import get_display

# Characters that change text direction, or take no space on screen.
DIRECTION = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
HIDDEN = "\u00ad\u200b\u200c\u200d\u2060\ufeff"


def on_screen(text):
    """The order a viewer that supports Arabic draws the text in, left to right.
    Uses the standard Unicode rules, then drops the characters nobody can see."""
    shown = get_display(text, base_dir="L")
    return "".join(ch for ch in shown if ch not in DIRECTION + HIDDEN)


def is_special(ch):
    """Invisible characters and Arabic digits: easy to miss, so they get spelled out."""
    return ch in DIRECTION + HIDDEN or (ch.isdigit() and not ch.isascii())


def reveal(text):
    """The stored text with every easy-to-miss character spelled out, e.g. [U+202E]."""
    return "".join(f"[U+{ord(ch):04X}]" if is_special(ch) else ch for ch in text)


def specials(text):
    """Names of the easy-to-miss characters, each once, in order."""
    seen = dict.fromkeys(ch for ch in text if is_special(ch))
    return [f"U+{ord(ch):04X} {unicodedata.name(ch, 'unnamed')}" for ch in seen]
