"""
Harmless log events in Arabic, Persian, Urdu and mixed text, as offices in those languages would really write
them, to count false alarms. They are made up: no real person, company or log is in here.

    python tools/benign.py                   how many set off a check, for each kind
    python tools/benign.py --show            also show them

Right-to-left typing is full of invisible characters. Persian and Urdu words need the joiner U+200C, Word and
Windows add U+200E and U+200F, and messages from phones have U+2068 around names. None of that is a trick.
"""

import argparse
import collections
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FILES = {
    "ar": (
        "تقرير الاجتماع",
        "فاتورة رقم ١٠٢٣",
        "فاتورة رقم 1023",
        "عقد الإيجار (نسخة 2)",
        "كشف حساب ديسمبر ٢٠٢٦",
        "السيرة الذاتية - أحمد",
        "خطة العمل Q4",
        "محضر Meeting 12",
        "بيانات_العملاء",
        "رواتب-الموظفين-2026",
        "عرض السعر v2.1",
        "الـفـاتـورة",
        "كـــلمة",
        "مُلاحَظَات",
        "نموذج HR-07",
        "صورة IMG_2031",
        "إجازة سنوية",
        "تصميم Logo نهائي",
        "ملف PDF مهم",
        "أرشيف ٢٠٢٥–٢٠٢٦",
    ),
    "fa": (
        "گزارش ماهانه",
        "می\u200cخواهم",
        "فایل\u200cهای پروژه",
        "قرارداد ۱۴۰۵",
        "صورت\u200cحساب شماره ۲۳",
        "نامه\u200cی اداری",
        "لیست PDF\u200cها",
        "کتاب\u200cخانه",
        "برنامه\u200cریزی Q4",
        "پشتیبان\u200cگیری",
        "HTML\u200cهای جدید",
        "حقوق آذر ۱۴۰۵",
        "طرح\u200cها و نقشه\u200cها",
    ),
    "ur": (
        "ماہانہ رپورٹ",
        "تنخواہ دسمبر ۲۰۲۶",
        "معاہدہ نمبر ۱۲",
        "بل نمبر 4471",
        "درخواست برائے چھٹی",
        "میٹنگ Notes",
        "کتب\u200cخانہ",
        "خریداری آرڈر PO-118",
        "طلبہ کی فہرست",
        "ہفتہ وار جائزہ",
    ),
}
ENDINGS = (".docx", ".pdf", ".xlsx", ".jpg", ".zip", ".txt")
USERS = {
    "ar": ("LAB\\هدى", "أحمد العلي", "سارة"),
    "fa": ("LAB\\زهرا", "رضا کریمی", "مریم"),
    "ur": ("LAB\\عائشہ", "احمد خان", "بلال"),
}
FOLDERS = {"ar": "المستندات", "fa": "اسناد", "ur": "دستاویزات"}
PROGRAMS = {
    "ar": (
        "تثبيت الطابعة",
        "تثبيت الطابعة\u200f",
        "المحاسب",
        "برنامج الرواتب",
        "تحديث البرنامج ٢",
        "القرآن الكريم",
        "إعداد الطابعة HP",
        "\u200fالمحاسب",
    ),
    "fa": (
        "نصب چاپگر",
        "نصب چاپگر\u200f",
        "حسابداری",
        "به\u200cروزرسانی",
        "نرم\u200cافزار حقوق",
        "\u200fفرهنگ لغت",
        "نصب\u200cکننده",
    ),
    "ur": ("پرنٹر انسٹال", "پرنٹر انسٹال\u200f", "اکاؤنٹنگ", "ان پیج", "تنخواہ پروگرام"),
}
AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "WhatsApp/2.26.50 A",
    "Dalvik/2.1.0 (Linux; U; Android 16; ar-QA)",
    "تطبيق-الأخبار/3.2 (Android)",
)
DATES = (
    "\u200e2026/\u200e12/\u200e30",
    "\u200e30/\u200e12/\u200e2026 08:14:37 ص",
    "30\u200f/12\u200f/2026",
    "٣٠\u200f/١٢\u200f/٢٠٢٦ ٨:١٤:٣٧ ص",
    "۱۴۰۵/۱۰/۰۹",
    "10\u200f/رجب\u200f/1448",
    "\u200eWednesday, \u200eDecember \u200e30, \u200e2026",
    "30\u200e.12\u200e.2026",
    "الأربعاء، ٣٠ ديسمبر ٢٠٢٦ 08:14",
    "\u200f30\u200f/12\u200f/2026 8:14 م",
    "2026-12-30 08:14 AM",
    "چهارشنبه ۹ دی ۱۴۰۵",
)


def _coded(text):
    return "".join(f"%{b:02X}" for b in text.encode())


def documents():
    """Opening and saving documents."""
    for lang, names in FILES.items():
        for name, ending in itertools.product(names, ENDINGS):
            path = f"C:\\Users\\user\\{FOLDERS[lang]}\\{name}{ending}"
            yield {
                "Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                "CommandLine": f'WINWORD.EXE /n "{path}"',
                "User": USERS[lang][0],
            }
            yield {"TargetFilename": path.replace(ending, "\u200f" + ending)}


def programs():
    """Real programs and installers with a right-to-left name."""
    for names in PROGRAMS.values():
        for name, ending in itertools.product(names, (".exe", ".msi", ".lnk", ".bat")):
            path = f"C:\\Program Files\\{name}\\{name}{ending}"
            yield {"Image": path, "CommandLine": f'"{path}" /silent', "ParentImage": "C:\\Windows\\explorer.exe"}
            yield {"Image": f"C:\\Users\\user\\Downloads\\{name}{ending}"}


def dates():
    """Dates as Windows and phones write them."""
    for date, names in itertools.product(DATES, FILES.values()):
        yield {"message": f"{names[0]}: {date}", "time": date}
        yield (
            {"message": f"Backup finished {date}"}
            if date.isascii() or "\u200e" in date
            else {"message": f"تم النسخ {date}"}
        )


def web():
    """Web requests, plain and coded."""
    for names, agent in itertools.product(FILES.values(), AGENTS):
        for name in names:
            yield {
                "line": f'10.1.2.3 - - [30/Dec/2026:08:14:37 +0300] "GET /files/{_coded(name)}.pdf HTTP/1.1" '
                f'200 512 "-" "{agent}"'
            }
            yield {"c-uri": f"https://portal.example.com/بحث?q={name}&lang=ar", "cs-user-agent": agent}
            yield {"c-uri": f"https://www.example.com/search?q=%E2%80%8F{_coded(name)}+2026&page=2"}
    for host in ("موقع.قطر", "xn--4gbrim.xn--wgbl6a", "أخبار.example.com", "xn--igbi0gl.com", "\u202bموقع\u202c.قطر"):
        yield {"QueryName": host, "url": f"https://{host}/الرئيسية"}


def mail():
    """Mail and chat text."""
    import base64

    for lang, names in FILES.items():
        for name in names:
            data = base64.b64encode(f"{name}\u200f".encode()).decode()
            yield {"Subject": f"=?UTF-8?B?{data}?=", "From": f"{USERS[lang][1]} <user@example.com>"}
            yield {"Subject": f"Re: {name}\u200f", "Attachment": f"\u2068{name}.pdf\u2069"}
            yield {"message": f"\u2068{USERS[lang][1]}\u2069 sent \u2068{name}\u2069"}
            yield {"html": f"<p dir=rtl>{name}&nbsp;&rlm;(2026)&lrm;</p>"}


def commands():
    """Copying, moving, archiving and administration."""
    for lang, names in FILES.items():
        for name in names:
            for command in (
                'robocopy "D:\\{0}" "E:\\Backup\\{0}" /E',
                'copy "{0}.docx" "D:\\Archive\\"',
                'xcopy "C:\\Data\\{0}" D:\\ /s',
                "cp -p '{0}.pdf' /backup/",
                "tar czf backup.tar.gz '{0}'",
                "powershell.exe -Command \"Get-ChildItem '{0}' | Measure-Object\"",
                "mkdir -p '{0}'",
                'git commit -m "إضافة {0} – Login"',
                "python report.py --title '{0}' --year ٢٠٢٦",
            ):
                yield {"CommandLine": command.format(name), "User": USERS[lang][0]}
    for year in ("٢٠٢٦", "۱۴۰۵", "२०२६"):
        yield {"CommandLine": f"mkdir -p {year}"}
        yield {"CommandLine": f"cp -p {year} /backup"}
        yield {"CommandLine": f'net user huda /comment:"موظفة منذ {year}"'}


def windows():
    """Windows' own event texts."""
    for lang, users in USERS.items():
        for user in users:
            yield {
                "Message": f"تم تسجيل الدخول إلى حساب بنجاح.\r\n\r\nالموضوع:\r\n\tاسم الحساب:\t\t{user}\r\n"
                "\tمجال الحساب:\t\tLAB\r\n"
            }
            yield {"Message": f"یک حساب با موفقیت وارد شد.\r\nنام حساب:\t{user}\r\nنوع ورود:\t۳"}
            yield {"ShareName": f"\\\\server\\{FOLDERS[lang]}", "SubjectUserName": user, "IpAddress": "::ffff:10.1.2.3"}
            yield {"TaskName": f"\\النسخ الاحتياطي\\{user}", "Printer": "طابعة الدور الأول (HP LaserJet 400)"}
    for text in (
        "الإصدار ١٠.٠.٢٢٦٣١",
        "نسخة ٣.٢.١",
        "الحرارة -٥°",
        "٪١٠٠",
        "الهاتف: ٠٠٩٧٤ ٥٥٥٥ ١٢٣٤",
        "\u202a+974 5555 1234\u202c",
        "﷽",
        "العدد: ١٬٢٣٤٫٥٦",
        "خطأ 0x80070005: تم رفض الوصول",
        "السعر: 250 ر.ق.\u200f",
        "النسبة 45%\u200f",
        "Wi\u2011Fi متصل",
        "👨\u200d👩\u200d👧 العائلة",
        "❤\ufe0f شكراً",
    ):
        yield {"Message": text, "line": f"INFO {text}"}


KINDS = (documents, programs, dates, web, mail, commands, windows)


def forms(event):
    """The event as a log would keep it: fields, one JSON line, and JSON with \\u codes."""
    yield event
    yield {"line": json.dumps(event, ensure_ascii=False)}
    yield {"line": json.dumps(event)}


def measure():
    """({kind: events}, [(kind, check id, severity, text)])"""
    from sarab.scan import check_text

    count, alarms = collections.Counter(), []
    for kind in KINDS:
        for event in kind():
            count[kind.__name__] += 1
            noticed = {}
            for form in forms(event):
                for value in form.values():
                    for check, text, *_ in check_text(value):
                        noticed.setdefault(check.id, (check.severity, text))
            alarms += [(kind.__name__, name, *found) for name, found in noticed.items()]
    return count, alarms


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--show", action="store_true")
    a = ap.parse_args()
    count, alarms = measure()
    for kind in KINDS:
        found = collections.Counter(f"{name} ({severity})" for k, name, severity, _ in alarms if k == kind.__name__)
        print(f"{count[kind.__name__]:5} {kind.__name__:10} {dict(found) or 'quiet'}")
    print(f"{count.total():5} in all, each in 3 log forms: {len(alarms)} false alarms")
    if a.show:
        for kind, name, _, text in alarms:
            print(f"  {kind:10} {name:26} {ascii(text)[:150]}")


if __name__ == "__main__":
    main()
