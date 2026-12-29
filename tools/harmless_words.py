"""Counts false alarms on words people really write: every country name, language name and date format that
Windows has (ICU data), in every language it knows. Nobody at Sarab chose these texts.
Run on Windows 10 or newer: python tools/harmless_words.py (takes about 20 seconds)"""
import collections
import ctypes
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sarab.scan import check_text  # noqa: E402

MOMENTS = (1798535000000.0, 1770000000000.0, 1783000000000.0)       # milliseconds since 1970


def texts():
    """(number of language settings, set of texts)"""
    icu, out = ctypes.CDLL("icu.dll"), set()
    icu.uloc_getISOLanguages.restype = icu.uloc_getISOCountries.restype = ctypes.POINTER(ctypes.c_char_p)
    icu.uloc_getAvailable.restype, icu.udat_open.restype = ctypes.c_char_p, ctypes.c_void_p
    room = ctypes.create_unicode_buffer(400)

    def add(function, *start, middle=()):
        error = ctypes.c_int(0)
        size = function(*start, room, 400, *middle, ctypes.byref(error))
        if error.value <= 0 and 0 < size < 400:
            out.add(room[:size])

    def codes(array):
        i = 0
        while array[i]:
            yield array[i]
            i += 1

    languages, countries = list(codes(icu.uloc_getISOLanguages())), list(codes(icu.uloc_getISOCountries()))
    settings = [icu.uloc_getAvailable(i) for i in range(icu.uloc_countAvailable())]
    for setting in settings:
        for code in languages:
            add(icu.uloc_getDisplayLanguage, code, setting)
        for code in countries:
            add(icu.uloc_getDisplayCountry, b"und_" + code, setting)
        for style in range(4):                          # from the full date to the shortest
            error = ctypes.c_int(0)
            form = icu.udat_open(style, style, setting, None, 0, None, 0, ctypes.byref(error))
            if error.value <= 0:
                for moment in MOMENTS:
                    add(icu.udat_format, ctypes.c_void_p(form), ctypes.c_double(moment), middle=(None,))
    return len(settings), out


if __name__ == "__main__":
    settings, words = texts()
    alarms = collections.defaultdict(set)
    for word in words:
        for text in (word, f'"C:\\Program Files\\Microsoft Office\\WINWORD.EXE" "C:\\Users\\huda\\{word}.docx"'):
            for check, *_ in check_text(text):
                alarms[check.id].add(word)
    print(f"{len(words)} different texts from {settings} language settings, each alone and as a file name")
    print(f"{len(set().union(*alarms.values()))} texts with a false alarm")
    for check, found in sorted(alarms.items()):
        print(f"  {check}: {len(found)}, for example {ascii(sorted(found)[:5])}")
