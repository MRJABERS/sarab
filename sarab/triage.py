"""
What an analyst needs after the alarm: an id that is the same in every scan, why the finding has its severity, what is
stored next to what a person sees, a search for the same thing in the SIEM, and how to contain and check it.
"""
import hashlib
import json
import re
import unicodedata

from .checks import BY_ID
from .display import on_screen, reveal, specials
from .score import RAISE, SIGNALS

# What to do after "What to do": (stop the damage, make sure), in English and Arabic.
_STEPS = {
    "program": (
        "If the file ran, take the computer off the network and stop the program. Block the file by its hash, "
        "not by its "
        "name: the name is a disguise. Keep a copy of the file and the log before you delete anything.",
        "Compare the hash and the signature with the real program. Search for the same hash on every computer, "
        "and look at "
        "what the program started, downloaded or sent.",
        "إن شُغّل الملف فافصل الجهاز عن الشبكة وأوقف البرنامج. احظر الملف ببصمته لا باسمه، فالاسم تمويه. "
        "احتفظ بنسخة من الملف والسجل قبل حذف أي شيء.",
        "قارن البصمة والتوقيع بالبرنامج الحقيقي. ابحث عن البصمة نفسها في كل الأجهزة، "
        "وانظر ماذا شغّل البرنامج أو نزّل أو أرسل."),
    "command": (
        "If nobody can explain the command, stop the process and pause the account that ran it. Keep the log "
        "line as it is "
        "stored: a copy from the screen can lose the hidden part.",
        "Read the command without the disguise and check what it did. Search for it on other computers, then "
        "test that your "
        "own rule for this command now finds the disguised form too.",
        "إن لم يستطع أحد تفسير الأمر فأوقف العملية وعلّق الحساب الذي شغّلها. احتفظ بسطر السجل كما هو مخزّن، "
        "فالنسخ من الشاشة قد يُسقط الجزء المخفي.",
        "اقرأ الأمر دون التمويه وتحقّق مما فعله. ابحث عنه في الأجهزة الأخرى، "
        "ثم اختبر أن قاعدتك لهذا الأمر تكشف الصيغة المموّهة أيضًا."),
    "network": (
        "Block the address in its stored form and in its readable form, at the proxy, in DNS and in the "
        "firewall. If someone "
        "typed a password there, change it and end their sessions.",
        "Search the proxy and DNS logs for everyone who opened the address, and check that nothing still "
        "connects to it.",
        "احظر العنوان بصيغته المخزّنة وبصيغته المقروءة في البروكسي وDNS وجدار الحماية. "
        "إن أدخل أحد كلمة مروره هناك فغيّرها وأنهِ جلساته.",
        "ابحث في سجلات البروكسي وDNS عن كل من فتح العنوان، وتأكد من أنه لا يوجد ما يتصل به الآن."),
    "terminal": (
        "Keep the original log or file as evidence, and do not print it in a terminal again. If the hidden part "
        "is a command "
        "that ran, stop the process and pause the account.",
        "Compare the whole stored line with what the person at the terminal says they saw. Check other lines "
        "from the same "
        "source for more codes.",
        "احتفظ بالسجل أو الملف الأصلي كدليل ولا تعرضه في الطرفية مجددًا. إن كان الجزء المخفي أمرًا نُفّذ "
        "فأوقف العملية وعلّق الحساب.",
        "قارن السطر المخزّن كاملًا بما يقول من كان أمام الطرفية إنه رآه، وافحص بقية الأسطر من المصدر نفسه."),
    "message": (
        "Keep this text away from AI tools. If one has read it already, pause it and take back the access it "
        "does not need.",
        "Look at what the AI tool did after it read the text: messages, files, commands and web requests.",
        "أبعد هذا النص عن أدوات الذكاء الاصطناعي. إن قرأته أداة فأوقفها مؤقتًا واسحب الصلاحيات التي لا تحتاجها.",
        "انظر ماذا فعلت الأداة بعد قراءة النص: الرسائل والملفات والأوامر وطلبات الويب."),
    "copy": (
        "If the copy is still running, stop it. Do not write to either folder until you know which one was emptied.",
        "Compare both folders with the last backup, and ask the person who ran it which folder they meant.",
        "إن كان النسخ ما زال يعمل فأوقفه. لا تكتب في أي من المجلدين حتى تعرف أيهما أُفرغ.",
        "قارن المجلدين بآخر نسخة احتياطية، واسأل من شغّل الأمر أي مجلد كان يقصد."),
    "source": (
        "Do not merge or build this version. If it was built already, take the build back and change every "
        "password and key "
        "that the build could read.",
        "Run sarab code on the whole project again, and read the other changes by the same author.",
        "لا تدمج هذه النسخة ولا تبنِها. إن بُنيت من قبل فاسحب ما بُني وغيّر كل كلمة مرور ومفتاح يمكن للبناء قراءته.",
        "شغّل sarab code على المشروع كله مجددًا، واقرأ التغييرات الأخرى للشخص نفسه."),
    "team": (
        "Follow your team's own steps for this check. Keep the log before you change anything.",
        "Search for the same text in your other logs, and note in the ticket what explained it.",
        "اتبع خطوات فريقك لهذا الفحص، واحتفظ بالسجل قبل تغيير أي شيء.",
        "ابحث عن النص نفسه في سجلاتك الأخرى، واكتب في التذكرة ما الذي فسّره."),
}
_KIND = {
    "program": ("direction-in-program", "override", "padded-extension", "lookalike-letters", "digit-in-word",
                "imitates-program", "direction-without-arabic"),
    "command": ("hidden-in-word", "marks-in-word", "odd-dash", "disguised-sign", "odd-space"),
    "network": ("arabic-port", "wide-characters", "fake-domain"),
    "terminal": ("terminal-codes", "overwritten-line"),
    "message": ("invisible-tags", "code-hidden-message", "code-hidden-instruction", "code-comment-instruction"),
    "copy": ("swapped-names",),
    "source": ("code-direction-control", "code-invisible", "code-lookalike", "code-file-name", "code-terminal-codes",
               "code-direction-mark"),
}
KIND = {check: kind for kind, checks in _KIND.items() for check in checks}
_MEANS = {
    "high": ("text like this hides what really runs or opens, and ordinary writing does not produce it",
             "نص كهذا يخفي ما يعمل أو يُفتح فعلًا، والكتابة العادية لا تنتجه"),
    "medium": ("attackers use it, but copying from a web page or a document can cause it too",
               "يستخدمه المهاجمون، لكن النسخ من صفحة ويب أو مستند قد يسببه أيضًا"),
    "low": ("it often has a harmless reason, so read it together with the other findings",
            "كثيرًا ما يكون له سبب بريء، فاقرأه مع بقية النتائج"),
}
_LEVEL_AR = {"high": "مرتفع", "medium": "متوسط", "low": "منخفض"}


def steps(check):
    """(contain, verify, contain in Arabic, verify in Arabic)"""
    return _STEPS[KIND.get(check, "team")]


def _hash(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def record_key(fields):
    """The same for the same record in every scan, whatever the file is called and wherever the line is."""
    return _hash(fields)


def ids(finding):
    """(finding id, incident id). Everything found in one record has the same incident id."""
    key = [finding.record or [finding.where], finding.check, finding.field, finding.text]
    return "SF-" + _hash(*key), "SI-" + _hash(key[0])


def reason(finding):
    """Why the finding has its severity: (English, Arabic)."""
    start = BY_ID[finding.check].severity
    means = _MEANS[start]
    signals = [SIGNALS[s] for s in finding.signals]
    points = " ".join(f"+{p} {en}." for p, en, _ in signals)
    points_ar = " ".join(f"+{p} {ar}." for p, _, ar in signals)
    if finding.raised:
        why = "the file is a critical one" if "critical" in finding.signals else (
            f"the record has a second trick and at least {RAISE} extra points")
        why_ar = "الملف من الملفات الحساسة" if "critical" in finding.signals else (
            f"في السجل حيلة ثانية و{RAISE} نقطة إضافية على الأقل")
        first = f"Raised from {start} to {finding.severity}, because {why}."
        first_ar = f"رُفع من {_LEVEL_AR[start]} إلى {_LEVEL_AR[finding.severity]} لأن {why_ar}."
    else:
        first, first_ar = f"{start.capitalize()}: {means[0]}.", f"{_LEVEL_AR[start]}: {means[1]}."
    return (f"{first} Score {finding.score} of 100. {points}".strip(),
            f"{first_ar} الدرجة {finding.score} من 100. {points_ar}".strip())


def seen(text):
    """What a person sees, in the order it is drawn from left to right. Characters that control a screen are left out,
    so it is safe to show."""
    return "".join(" " if ch.isspace() else ch for ch in on_screen(text)
                   if ch.isspace() or unicodedata.category(ch)[0] != "C")


def evidence(finding):
    out = {"stored": reveal(finding.text), "seen": seen(finding.text), "characters": specials(finding.text)}
    if finding.layers:
        out["coded"] = reveal(finding.layers[0][1])
    return out


LONGEST = 80                                            # characters of the log in one search
_EDGE = re.compile(r"[\s\"'\\/?&=<>|,;:(){}\[\]]")


def word(text, start, end):
    """The word around the place text[start:end], to search for it."""
    a, b = start, end
    while a > 0 and start - a < LONGEST // 2 and not _EDGE.match(text[a - 1]):
        a -= 1
    while b < len(text) and b - end < LONGEST // 2 and not _EDGE.match(text[b]):
        b += 1
    # a very long match: the part around its start. Never cut before the trick itself begins
    return text[a:min(b, max(start + LONGEST // 2, a + LONGEST))]


_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _-%")      # mean only themselves


def _pattern(text, code):
    """A search for exactly this text. The text comes from an attacker, so only letters, digits and a few harmless
    signs are copied. Everything else becomes a code, so nothing in it can end the search and start a command."""
    return "".join(ch if ch in _SAFE else code(ch) for ch in text)


_WEB = re.compile(r"ur[il]|agent|referr?er|domain|dns|host|query|c-ip", re.I)


def hunt(finding):
    """Searches for the same text, and for the hash of the disguised file, in the last 30 days: {"kql", "eql", "spl"}.
    Empty for source code, which is not in a SIEM."""
    if finding.check.startswith("code-") or not finding.word:
        return {}
    web = _WEB.search(finding.field) is not None
    file = next((f for f in finding.files if f["flagged"]), {})
    known = [(kind, file[kind]) for kind in ("sha256", "sha1", "md5") if kind in file]
    k = "(?i)" + _pattern(finding.word, lambda ch: f"\\\\x{{{ord(ch):04X}}}")
    if web:
        kql = (f'let bad = "{k}"; _Im_WebSession(starttime=ago(30d)) | where Url matches regex bad or '
               "HttpUserAgent matches regex bad or HttpReferrer matches regex bad | project TimeGenerated, "
               "SrcIpAddr, SrcUsername, Url, "
               "HttpUserAgent")
        fields = ("url.original", "url.full", "url.query", "url.domain", "dns.question.name", "user_agent.original")
    else:
        kql = (f'let bad = "{k}"; union DeviceProcessEvents, DeviceFileEvents | where Timestamp > ago(30d) | where '
               "ProcessCommandLine matches regex bad or InitiatingProcessCommandLine matches regex bad or "
               "FolderPath matches "
               "regex bad or FileName matches regex bad" + "".join(f' or {k.upper()} == "{v}"' for k, v in known)
               + " | project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, "
               "ProcessCommandLine, "
               "SHA256, SHA1")
        fields = ("process.command_line", "process.executable", "process.parent.command_line", "file.path")
    # * and ? mean something in this kind of search. A ? fits any one character, so also itself.
    e = _pattern(finding.word, lambda ch: "?" if ch in "*?" else f"\\u{{{ord(ch):04x}}}")
    eql = "any where " + " or ".join(f'?{name} : "*{e}*"' for name in fields)
    if not web:
        eql += "".join(f' or ?process.hash.{k} == "{v}" or ?file.hash.{k} == "{v}"' for k, v in known)
    # Splunk searches the event as it came in, and JSON writes a \ twice
    s = _pattern(finding.word, lambda ch: f"\\x{{{ord(ch):04X}}}" + ("{1,2}" if ch == "\\" else ""))
    spl = f'index=* earliest=-30d | regex _raw="(?i){s}{"".join("|" + v for _, v in known)}" ' \
          "| table _time, host, user, source, _raw"
    return {"kql": kql, "eql": eql, "spl": spl}


def triage(finding):
    """Everything above for one finding, as the JSON output writes it."""
    (fid, incident), (why, why_ar), (contain, verify, contain_ar, verify_ar) = (
        ids(finding), reason(finding), steps(finding.check))
    return {"id": fid, "incident": incident, "severity_reason": why, "severity_reason_ar": why_ar,
            "evidence": evidence(finding), "hunt": hunt(finding), "contain": contain, "contain_ar": contain_ar,
            "verify": verify, "verify_ar": verify_ar}
