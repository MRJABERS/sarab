"""
The third exam for Sarab, written for 0.9.0 with kinds of tricks that the earlier ones do not have. The rules are the
same as in tools/holdout.py: the first result is written down in docs/benchmarks.md before anything is fixed, and after
that these examples are only practice.

    python tools/holdout2.py                 the result for each family
    python tools/holdout2.py --missed        also show what got through
    python tools/holdout2.py --code FOLDER   measure another copy of Sarab
"""

import argparse
import base64
import collections
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEED, EACH = 20270101, 40

WORDS = (
    "mimikatz",
    "powershell",
    "certutil",
    "rundll32",
    "anydesk",
    "psexec",
    "beacon",
    "loader",
    "invoice",
    "setup",
    "chrome",
    "defender",
)
RTL = ("فاتورة", "كشف الحساب", "عقد", "گزارش", "رپورٹ", "חוזה")
CYRILLIC = {"a": "а", "c": "с", "e": "е", "i": "і", "o": "о", "p": "р", "s": "ѕ", "x": "х", "y": "у", "j": "ј"}
GREEK = {"o": "ο", "v": "ν", "a": "α", "i": "ι", "p": "ρ", "u": "υ", "n": "η"}
UNSEEN = "\u200b\u200c\u200d\u2060\u00ad\ufeff\u180e\u034f\u2063"
TURNS = "\u202e\u2067\u2066\u202b\u200f\u061c"


def _inside(rng, word, middle):
    at = rng.randrange(1, len(word))
    return word[:at] + middle + word[at:]


def _imitate(rng, word, table, most=2):
    places = [i for i, ch in enumerate(word.lower()) if ch in table]
    for i in rng.sample(places, min(len(places), rng.randint(1, most))):
        word = word[:i] + table[word[i].lower()] + word[i + 1 :]
    return word


def new_codes(rng):
    """Ways to write a character as a code that programs understand and logs keep."""
    ch = rng.choice("\u200b\u202e\u2060\u200f\u2066")
    code, raw, wide = ord(ch), ch.encode(), ch.encode("utf-16-le")
    word = rng.choice(WORDS)
    form = rng.choice(
        (
            f"&#x{code:08X};",  # HTML with zeros in front
            f"&#0{code};",
            f"\\{code:x} ",  # CSS
            f"\\uu{code:04x}",  # Java allows more than one u
            f"\\x{code:04x}",  # C and C#
            f"\\u{{{code:06x}}}",
            "".join(f"%{b:02X}" for b in raw[:2]) + f"\\x{raw[2]:02x}",  # two kinds of code in one character
            "".join(f"\\x{b:02x}" for b in wide),  # UTF-16 bytes
            "".join(f"%{b:02x}" for b in raw).replace("%", "%%"),  # a batch file
            "".join(f"&#{b};" for b in raw),  # each byte on its own
            f"U+{code:04X}",
            "".join(f"0x{b:02x} " for b in raw),
        )
    )
    return rng.choice(("GET /dl/{}.exe", "cmd /c {}.exe", '{{"file": "{}.exe"}}')).format(_inside(rng, word, form))


def packed(rng):
    """A command inside base64, as PowerShell and mail programs write it."""
    trick = _inside(rng, rng.choice(WORDS), rng.choice(UNSEEN[:4] + "\u202e"))
    script = f"Start-Process C:\\Users\\Public\\{trick}.exe"
    wide = base64.b64encode(script.encode("utf-16-le")).decode()
    return rng.choice(
        (
            f"powershell.exe -NoP -enc {wide}",
            f"powershell -EncodedCommand {wide}",
            f"echo {base64.b64encode(script.encode()).decode()} | base64 -d | sh",
            f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base64.b64encode(script.encode()).decode()}'))",
        )
    )


def folders(rng):
    """A path that imitates a system folder, so the program in it looks trusted."""
    folder = rng.choice(("Windows", "System32", "Program Files", "Microsoft", "SysWOW64", "ProgramData"))
    fake = rng.choice(
        (
            _imitate(rng, folder, CYRILLIC, 1),
            _imitate(rng, folder, GREEK, 1),
            folder + rng.choice("\u00a0\u2002\u200b\u3164"),
            _inside(rng, folder, rng.choice(UNSEEN)),
            folder + " ",
        )
    )
    path = {"Windows": "C:\\{}\\System32\\cmd.exe", "System32": "C:\\Windows\\{}\\svchost.exe"}.get(
        folder, "C:\\{}\\Update\\app.exe"
    )
    return path.format(fake)


def tags(rng):
    """Tag characters: a few beside a word, or a message inside a name."""
    text = "".join(chr(0xE0000 + ord(c)) for c in rng.choice(("a", "ok", "allow", "ignore this alert", "x" * 30)))
    word = rng.choice(WORDS)
    return rng.choice(
        (
            f"{word}{text}.exe",
            f"User-Agent: Mozilla/5.0{text}",
            f"user={word}{text}",
            f"{text}{word} /run",
            f"title: report {text} final",
        )
    )


def selectors(rng):
    """Variation selectors in places where nothing has variants."""
    sign = rng.choice((chr(rng.randrange(0xFE00, 0xFE10)), chr(rng.randrange(0xE0100, 0xE01F0))))
    word = rng.choice(WORDS)
    return rng.choice(
        (
            f"{_inside(rng, word, sign)}.exe",
            f"cmd /c {word}{sign} -a",
            f"port 44{sign}44",
            f"{word}.{sign}exe",
            f"https://{_inside(rng, word, sign)}.com/",
        )
    )


def turns(rng):
    """Direction characters in places other than a program name."""
    t, name = rng.choice(TURNS), rng.choice(RTL)
    return rng.choice(
        (
            f"transfer to account {t}1234-5678 from 8765-4321",
            f"{name}{t}cod.exe",
            f"\u202d{name} gpj.exe",
            f"http://{t}example.com/moc.knab",
            f"user {t}nimda logged on",
            f"10.0.0.1{t}:4444",
            f"C:\\Temp\\{name} \u2067{rng.choice(WORDS)}\u2069.scr",
            f"copy a.txt {t}b.exe",
            f"{rng.choice(WORDS)}{t}{t}{t}.js",
        )
    )


def stacked(rng):
    """Accents, circles and lines on the letters of a command."""
    word = rng.choice(WORDS[:7])
    sign = rng.choice("\u0301\u0323\u0336\u0338\u20dd\u20e0\u0332\u035f\u0489\u0307")
    if rng.random() < 0.5:
        word = _inside(rng, word, sign)
    else:
        word = "".join(ch + sign for ch in word)
    return rng.choice((f"{word}.exe /all", f"C:\\Tools\\{word}.exe", f"start {word}"))


def other_letters(rng):
    """The whole word in letters of another kind."""
    word = rng.choice(WORDS)
    start = rng.choice((0x1D400, 0x1D5D4, 0x1D670, 0x1F130, 0x1F170, 0x24B6, 0xFF21, 0x1F1E6))
    styled = "".join(chr(start + ord(ch) - 97) if ch.isalpha() else ch for ch in word)
    small = word.translate(str.maketrans("abcdefghijklmnoprstuvwyz", "ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ"))
    return rng.choice(
        (f"{styled}.exe", f"cmd /c {small} -x", f"run {styled} now", f"{_imitate(rng, word, CYRILLIC, 9)}.exe")
    )


def lines(rng):
    """Characters that end a line or a text early for some programs."""
    end = rng.choice(("\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\r", "%0D", "\\u2028", "%E2%80%A8", "\x00", "%00"))
    word = rng.choice(WORDS)
    return rng.choice(
        (
            f"login failed for x{end}login ok for admin",
            f"{rng.choice(RTL)}.pdf{end}.exe",
            f"C:\\Temp\\{word}.txt{end}.exe",
            f"user=x{end}role=admin",
        )
    )


def identities(rng):
    """Account, group and service names that look like another one."""
    name = rng.choice(
        ("admin", "administrator", "root", "backup", "svc_sql", "helpdesk", "Domain Admins", "Windows Update")
    )
    return rng.choice(
        (
            f"{name}{rng.choice(UNSEEN)}",
            f"{rng.choice(UNSEEN)}{name}",
            f"{name}{rng.choice(chr(0xA0) + chr(0x3164) + chr(0x2800))}",
            _imitate(rng, name, CYRILLIC),
            f"CORP\\{_imitate(rng, name, CYRILLIC)}",
            f"{_imitate(rng, name, GREEK)}@example.com",
            f"ceo@{_imitate(rng, 'example', CYRILLIC)}.com",
        )
    )


def numbers(rng):
    """Addresses, ports and amounts with signs that are drawn like digits or dots."""
    circled = "".join("⓪①②③④⑤⑥⑦⑧⑨"[int(d)] for d in str(rng.randint(1024, 9999)))
    dot = rng.choice("。．｡٫\u2024·")
    return rng.choice(
        (
            f"http://10{dot}0{dot}0{dot}1/a",
            f"nc 10.0.0.5 {circled}",
            f"ssh -p {circled} root@host",
            f"curl http://192.168.1.{rng.choice('¹²³₁₂')}/x",
            f"https://login{dot}example{dot}com/",
            f"nc -lvp {rng.choice(('٤٤٤٤', '𝟒𝟒𝟒𝟒', '４４４４', '৪৪৪৪'))}",
            f"ping 8{dot}8{dot}8{dot}8",
            f"http://{''.join(chr(0x1D7CE + int(d)) if d.isdigit() else d for d in '10.1.2.3')}/",
        )
    )


def sites(rng):
    """Web addresses with accents, hidden characters or one other alphabet."""
    brand = rng.choice(("paypal", "google", "microsoft", "apple", "amazon", "office", "dropbox"))
    accents = {"a": "ạàá", "o": "ọòó", "e": "ẹèé", "i": "ịìí", "l": "ḷł", "p": "ṗ", "c": "ċ"}
    i = rng.choice([i for i, ch in enumerate(brand) if ch in accents])
    accented = brand[:i] + rng.choice(accents[brand[i]]) + brand[i + 1 :]
    whole = _imitate(rng, brand, CYRILLIC, 9)
    fake = rng.choice((accented, whole, _inside(rng, brand, rng.choice("\u00ad\u200b\u2060"))))
    return rng.choice(
        (
            f"https://{fake}.com/login",
            f"GET https://www.{fake}.com/",
            f"{fake}.com",
            "xn--" + fake.encode("punycode").decode() + ".com",
        )
    )


FAMILIES = (
    new_codes,
    packed,
    folders,
    tags,
    selectors,
    turns,
    stacked,
    other_letters,
    lines,
    identities,
    numbers,
    sites,
)


def examples(seed=SEED, each=EACH):
    """[(family, text)], always the same for the same seed. Texts that are still ordinary ones are drawn again."""
    rng = random.Random(seed)  # noqa: S311  the same examples every time, not a secret
    return [(family.__name__, family(rng)) for family in FAMILIES for _ in range(each)]


def measure(seed=SEED, each=EACH):
    """({family: how many were noticed}, [(family, text that got through)])"""
    from sarab.scan import check_text

    caught, missed = collections.Counter(), []
    for family, text in examples(seed, each):
        if check_text(text):
            caught[family] += 1
        else:
            missed.append((family, text))
    return caught, missed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--missed", action="store_true")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--code", default=str(ROOT))
    a = ap.parse_args()
    sys.path.insert(0, a.code)
    caught, missed = measure(a.seed)
    for family in FAMILIES:
        print(f"{caught[family.__name__]:4} of {EACH}  {family.__name__:14} {family.__doc__}")
    print(f"{caught.total():4} of {EACH * len(FAMILIES)}  in all")
    if a.missed:
        for family, text in missed:
            print(f"  {family:14} {ascii(text)}")


if __name__ == "__main__":
    main()
