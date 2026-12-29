"""Builds sarab/lookalikes.json: every character that looks like one ASCII character, or becomes one.
Run on Windows 10 or newer: python tools/build_lookalikes.py

- "looks": Unicode's own list of confusable characters (UTS #39), read through the ICU library in Windows.
- "becomes": characters that Windows itself turns into an ASCII one when a program uses an old code page.
Unicode data: Copyright 1991-present Unicode, Inc., under the Unicode License v3 (unicode.org/license.txt)."""
import ctypes
import json
import unicodedata
from pathlib import Path

PAGE = Path(__file__).resolve().parent.parent / "sarab" / "lookalikes.json"
CODE_PAGES = (437, 850, 852, 855, 857, 862, 866, 874, 932, 936, 949, 950, *range(1250, 1259))


def skeletons():
    """A function that gives the simplest text that looks the same, by Unicode's rules."""
    icu, error = ctypes.CDLL("icu.dll"), ctypes.c_int(0)
    icu.uspoof_open.restype = ctypes.c_void_p
    checker, out = ctypes.c_void_p(icu.uspoof_open(ctypes.byref(error))), ctypes.create_string_buffer(400)

    def skeleton(text):
        error, raw = ctypes.c_int(0), text.encode()
        size = icu.uspoof_getSkeletonUTF8(checker, ctypes.c_uint32(0), raw, len(raw), out, 400, ctypes.byref(error))
        return out.raw[:size].decode() if error.value <= 0 else text
    return skeleton


def build():
    skeleton, windows = skeletons(), ctypes.WinDLL("kernel32")
    plain = {}
    for code in range(0x21, 0x7f):                      # l, 1, I and | share one skeleton: letters win
        look = skeleton(chr(code))
        if look not in plain or chr(code) == look:
            plain[look] = chr(code)
    looks, becomes = {}, {}
    for code in range(0x80, 0x110000):
        ch = chr(code)
        if 0xD800 <= code <= 0xDFFF or unicodedata.category(ch) in ("Cn", "Co"):
            continue
        same = plain.get(skeleton(ch))
        if same:
            looks.setdefault(same, []).append(ch)
        if code < 0x10000:
            for page in CODE_PAGES:
                out = ctypes.create_string_buffer(8)
                if windows.WideCharToMultiByte(page, 0, ch, 1, out, 8, None, None) == 1:
                    if 0x21 <= out.raw[0] < 0x7f and out.raw[0] != 0x3f:        # ? means: cannot be turned
                        becomes.setdefault(chr(out.raw[0]), []).append(ch)
                        break
    return {"source": "Unicode confusables (UTS #39) and Windows code pages, made by tools/build_lookalikes.py. "
                      "Unicode data: Copyright 1991-present Unicode, Inc., Unicode License v3.",
            "looks": {k: "".join(v) for k, v in sorted(looks.items())},
            "becomes": {k: "".join(v) for k, v in sorted(becomes.items())}}


if __name__ == "__main__":
    data = build()
    PAGE.write_text(json.dumps(data, indent=1) + "\n", encoding="ascii", newline="\n")
    print(sum(map(len, data["looks"].values())), "look alike,", sum(map(len, data["becomes"].values())), "are turned")
