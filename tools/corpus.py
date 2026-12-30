"""
A big collection of harmless events from offices in the Arab world, Iran and Pakistan, to count false alarms.
Every event is put together from parts by a fixed random seed. All people, companies and machines are made up.

    python tools/corpus.py                    20,000 events: false alarms for each check
    python tools/corpus.py --count 100000     more
    python tools/corpus.py --seed 7           other combinations
    python tools/corpus.py --show 5           also show 5 examples for each check
    python tools/corpus.py --write FILE       only write the events, as JSON lines, to load into a SIEM

The odd characters in here are the ones that real programs and keyboards produce. Arabic Windows starts the name of a
copy and of a screenshot with two U+200F. A Mac puts U+202F before AM and PM. Windows writes dates with U+200E, phones
put U+2068 around names, and French and Arabic text in North Africa has U+00A0 before a colon.
"""

import argparse
import base64
import collections
import json
import random
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SEED = 2027

FIRST = (
    "محمد أحمد فاطمة عائشة خالد مريم يوسف نورة عبد\u200cالله سلمى حمد لولوة جاسم شيخة إبراهيم آمنة طارق هند زياد رنا "
    "رضا زهرا مهدی نرگس حسین سارا بلال عائشہ زینب عمران ثناء گلناز شیلان ئازاد"
).split()
LAST = (
    "العلي الكواري المنصوري الهاجري الحربي بن\u00a0سالم الشمري القحطاني حداد خوري المصري التونسي بنعلي کریمی رضایی "
    "محمدی چوہدری خان قریشی کورد"
).split()
LATIN = "m.ahmed f.alali khaled.h noura sara.k admin.ar svc_backup y.hajri zahra.r bilal.khan".split()
SUBJECTS = (
    "تقرير المبيعات",
    "كشف الرواتب",
    "عقد الصيانة",
    "محضر اجتماع مجلس الإدارة",
    "فاتورة",
    "طلب إجازة",
    "خطة الطوارئ",
    "نموذج تقييم الموظف",
    "بيانات العملاء",
    "إقرار ضريبي",
    "أمر شراء",
    "سند قبض",
    "شهادة خبرة",
    "عرض سعر",
    "دليل المستخدم",
    "صور الموقع",
    "مخطط الدور الأول",
    "جدول المناوبات",
    "تصريح دخول",
    "رسالة تعميم",
    "گزارش فروش",
    "صورت\u200cجلسه",
    "فیش حقوقی",
    "درخواست مرخصی",
    "قرارداد نگه\u200cداری",
    "فهرست کارمندان",
    "ماہانہ رپورٹ",
    "تنخواہ کی فہرست",
    "چھٹی کی درخواست",
    "معاہدہ",
    "ڕاپۆرتی مانگانە",
    "لیستی کارمەندان",
    "مُذكَّرة داخليّة",
    "التــقــريــر الـسـنـوي",
    "إلى مَن يهمّه الأمر",
    "٪ نسبة الإنجاز",
    "ﻓﺎﺗﻮﺭﺓ ﻣﻤﺴﻮﺣﺔ",
)
EXTRA = (
    "",
    "",
    " 2026",
    " ٢٠٢٦",
    " (1)",
    " (٢)",
    " - نهائي",
    " v2",
    " Q4",
    "_final",
    " - Copy",
    " ۱۴۰۵",
    " HR",
    " رقم 1023",
    " رقم ١٠٢٣",
    " (نسخة موقعة)",
    " – معدّل",
    "، القسم المالي",
    " IT Dept",
    " 30-12-2026",
    " ٣٠-١٢-٢٠٢٦",
)
DOCUMENTS = (".docx", ".xlsx", ".pdf", ".pptx", ".jpg", ".zip", ".msg", ".txt", ".csv", ".png", ".accdb", ".dwg")
INSTALLERS = (
    "تثبيت الطابعة",
    "برنامج المحاسبة",
    "تحديث نظام الحضور",
    "المصحف",
    "أدوات الدعم الفني",
    "قارئ البطاقة",
    "النسخ الاحتياطي",
    "لوحة المفاتيح العربية",
    "نصب چاپگر",
    "نرم\u200cافزار حسابداری",
    "به\u200cروزرسانی سامانه",
    "پرنٹر انسٹال",
    "اردو کی بورڈ",
)
FOLDERS = (
    "المستندات",
    "سطح المكتب",
    "التنزيلات",
    "الموارد البشرية",
    "المالية",
    "المشتريات",
    "أرشيف ٢٠٢٥",
    "دسکتاپ",
    "اسناد",
    "دستاویزات",
    "Documents",
    "Shared\\المالية",
    "OneDrive - شركة المثال",
    "قسم IT",
    "مشاريع 2026",
)
AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_2 like Mac OS X; ar-QA) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 16; SM-S938B; ar-SA) AppleWebKit/537.36 Chrome/143.0 Mobile Safari/537.36",
    "WhatsApp/2.26.50.77 A",
    "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0; Pro)",
    "تطبيق_الموظفين/4.1 CFNetwork/1568 Darwin/25.1.0",
    "okhttp/5.0 (بوابة الخدمات)",
    "Dalvik/2.1.0 (Linux; U; Android 15; fa-IR)",
)
HOSTS = (
    "portal.example.com",
    "mail.example.qa",
    "موقع.قطر",
    "xn--4gbrim.xn--wgbl6a",
    "الخدمات.example.sa",
    "cdn.example.net",
    "xn--mgbh0fb.xn--kgbechtv",
    "bücher.example",
    "xn--bcher-kva.example",
    "المثال.امارات",
    "10.20.30.40",
)
MONTHS = ("يناير", "ديسمبر", "كانون\u00a0الأول", "دجنبر", "رجب", "رمضان", "آذر", "دی", "دسمبر")
ROLES = ("مدير", "Manager", "محاسب", "کارشناس")
TEAMS = (
    "المالية",
    "تقنية المعلومات",
    "Finance",
    "الموارد البشرية HR",
    "بخش فناوری",
    "شعبہ حسابات",
    "المشتريات والعقود",
)


class Maker:
    def __init__(self, seed):
        self.r = random.Random(seed)  # noqa: S311  made-up events, not a secret

    def pick(self, items):
        return self.r.choice(items)

    def person(self):
        return f"{self.pick(FIRST)} {self.pick(LAST)}"

    def account(self):
        return self.pick(
            (
                f"CORP\\{self.pick(LATIN)}",
                f"CORP\\{self.pick(FIRST)}",
                self.person(),
                f"{self.pick(LATIN)}@example.com",
                f"{self.person()} ({self.pick(LATIN)})",
            )
        )

    def number(self):
        n = str(self.r.randint(1, 99999))
        return n.translate(str.maketrans("0123456789", self.pick(("0123456789", "٠١٢٣٤٥٦٧٨٩", "۰۱۲۳۴۵۶۷۸۹"))))

    def day(self):
        """A date and time the way Windows, Office, phones and Macs write it."""
        y, m, d, h, s = (
            2026,
            self.r.randint(1, 12),
            self.r.randint(1, 28),
            self.r.randint(1, 12),
            self.r.randint(10, 59),
        )
        arabic = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
        return self.pick(
            (
                f"\u200e{y}/\u200e{m:02}/\u200e{d:02}",
                f"\u200e{d:02}/\u200e{m:02}/\u200e{y} {h:02}:{s}:{s} ص",
                f"{d}\u200f/{m}\u200f/{y}",
                f"{d}\u200f/{m}\u200f/{y}, {h}:{s}:{s} م".translate(arabic),
                f"{d:02}/{m:02}/{y} {h:02}:{s} م",
                f"{y}-{m:02}-{d:02}T{h:02}:{s}:00Z",
                f"{d} {self.pick(MONTHS)} {y}",
                f"{d} {self.pick(MONTHS)} {y}".translate(arabic),
                f"{h}:{s}\u202fPM",
                f"{d}/{m}/{y}, {h}:{s}\u202fAM",
                f"\u200eWednesday, \u200eDecember \u200e{d}, \u200e{y}, \u200f\u200e{h}:{s}:{s} AM",
                f"۱۴۰۵/{m:02}/{d:02}",
                f"\u200e{d:02}\u200e.\u200e{m:02}\u200e.\u200e{y} \u200f\u200e{h:02}:{s}",
                f"\u200f{d}\u200f/{m}\u200f/{y} {h}:{s} م",
            )
        )

    def name(self):
        base = self.pick(SUBJECTS) + self.pick(EXTRA)
        return self.pick(
            (
                base,
                base,
                base,
                f"{base} {self.person()}",
                f"\u200f\u200f{base} - نسخة",
                f"نسخة من {base}",
                f"{self.pick(LATIN)}_{base}",
                f"{base}\u200f",
                f"report {base}",
                f"{base} {self.number()}",
                f"\u2068{base}\u2069",
                f"{base} & {self.pick(SUBJECTS)}",
                f"[{base}]",
                f"«{base}»",
            )
        )

    def document(self):
        return self.name() + self.pick(DOCUMENTS)

    def picture(self):
        h, m, s = self.r.randint(1, 12), self.r.randint(10, 59), self.r.randint(10, 59)
        return self.pick(
            (
                f"\u200f\u200fلقطة الشاشة ({self.r.randint(1, 300)}).png",
                f"Screenshot 2026-12-30 at {h}.{m}.{s}\u202fPM.png",
                f"لقطة شاشة 2026-12-30 في {h}.{m}.{s} م.png",
                f"WhatsApp Image 2026-12-30 at {h}.{m}.{s} AM ({h}).jpeg",
                f"صورة واتساب بتاريخ 1448-07-21 في {h}.{m}.{s}_{m}ab.jpg",
                f"IMG-20261230-WA00{m}.jpg",
                "\u200f\u200fالتقاط.PNG",
                f"PTT-20261230-WA00{s}.opus",
                f"photo_٢٠٢٦-١٢-٣٠_{h}-{m}.jpg",
            )
        )

    def path(self, name):
        return self.pick(
            (
                f"C:\\Users\\{self.pick(LATIN)}\\{self.pick(FOLDERS)}\\{name}",
                f"C:\\Users\\{self.pick(FIRST)}\\{self.pick(FOLDERS)}\\{name}",
                f"\\\\fs01\\{self.pick(TEAMS)}\\{name}",
                f"D:\\{self.pick(FOLDERS)}\\{self.pick(TEAMS)}\\{name}",
            )
        )

    # --- one method for each kind of event

    def opened_document(self):
        path, app = (
            self.path(self.document()),
            self.pick(("WINWORD.EXE /n", "EXCEL.EXE", "Acrobat.exe", "notepad.exe", "mspaint.exe")),
        )
        return {
            "EventID": "1",
            "UtcTime": "2026-12-30 08:14:37.123",
            "Image": f"C:\\Program Files\\Apps\\{app.split()[0]}",
            "CommandLine": f'"C:\\Program Files\\Apps\\{app.split()[0]}" {" ".join(app.split()[1:])} "{path}"',
            "User": self.account(),
            "ParentImage": "C:\\Windows\\explorer.exe",
        }

    def saved_file(self):
        return {
            "EventID": "11",
            "TargetFilename": self.path(self.pick((self.document(), self.picture()))),
            "User": self.account(),
            "CreationUtcTime": self.day(),
        }

    def installer(self):
        name = self.pick(INSTALLERS)
        full = self.pick(
            (
                name,
                f"{name} 2",
                f"{name} {self.number()}",
                f"\u200f{name}",
                f"{name}\u200f",
                f"\u200f\u200f{name} - نسخة",
                f"{name} x64",
                f"Setup {name}",
                f"{name} (1)",
                f"{name}_v3",
            )
        ) + self.pick((".exe", ".msi", ".lnk", ".bat", ".cmd"))
        path = self.pick((f"C:\\Program Files\\{name}\\{full}", self.path(full)))
        return {
            "Image": path,
            "CommandLine": f'"{path}" /quiet /norestart',
            "User": self.account(),
            "ParentImage": "C:\\Windows\\explorer.exe",
            "Hashes": f"MD5={self.r.getrandbits(128):032X},SHA256={self.r.getrandbits(256):064X}",
        }

    def copied(self):
        a, b = self.pick((self.document(), self.pick(SUBJECTS))), self.pick(FOLDERS)
        return {
            "CommandLine": self.pick(
                (
                    f'robocopy "D:\\{b}" "\\\\backup01\\{b}" /MIR /R:2',
                    f'xcopy "{self.path(a)}" "E:\\{b}\\" /s /y',
                    f'copy "{a}" "\\\\fs01\\{b}\\{a}"',
                    f'move "{a}" "D:\\أرشيف\\"',
                    f"cp -p '{a}' '/backup/{b}/'",
                    f"mv '{a}' '{self.document()}'",
                    f"rsync -av '/srv/{b}/' backup:/srv/",
                    f"powershell.exe -NoProfile -Command \"Copy-Item '{a}' 'D:\\{b}'\"",
                    f'cmd.exe /c copy "{a}" "{self.document()}"',
                    f"scp -P 2222 '{a}' backup@10.1.2.3:/data/",
                    f'ren "{a}" "{self.document()}"',
                )
            ),
            "User": self.account(),
        }

    def administered(self):
        return {
            "CommandLine": self.pick(
                (
                    f'net user {self.pick(LATIN)} /comment:"{self.person()}، {self.pick(TEAMS)}"',
                    f'schtasks /create /tn "نسخ احتياطي {self.pick(TEAMS)}" /tr backup.cmd /sc daily',
                    f'reg add HKCU\\Software\\App /v الاسم /d "{self.person()}"',
                    f'mkdir "{self.pick(FOLDERS)}\\{self.number()}"',
                    f"mkdir -p {self.number()}",
                    f'git commit -m "{self.pick(SUBJECTS)} – fix #{self.r.randint(1, 900)}"',
                    f"python report.py --عنوان '{self.name()}' --year ٢٠٢٦",
                    f"powershell -Command \"Get-ADUser -Filter {{Name -like '*{self.pick(FIRST)}*'}}\"",
                    f'dsadd user "CN={self.person()},OU={self.pick(TEAMS)},DC=example,DC=qa"',
                    f'net use P: "\\\\fs01\\{self.pick(TEAMS)}" /persistent:yes',
                    f"tar -czf backup.tgz '{self.document()}'",
                    f'printui.exe /il /n "طابعة {self.pick(TEAMS)} (HP LaserJet {self.r.randint(100, 900)})"',
                )
            ),
            "User": self.account(),
        }

    def signed_in(self):
        return {
            "EventID": "4624",
            "TargetUserName": self.account(),
            "WorkstationName": f"PC-{self.r.randint(100, 999)}",
            "IpAddress": self.pick(("::ffff:10.1.2.3", "10.20.30.40")),
            "Message": f"تم تسجيل الدخول إلى حساب بنجاح.\r\n\r\nالموضوع:\r\n"
            f"\tمعرف الأمان:\t\tNULL SID\r\n\tاسم الحساب:\t\t{self.account()}\r\n"
            f"\tمجال الحساب:\t\tCORP\r\n\r\nنوع تسجيل الدخول:\t\t\t{self.r.randint(2, 11)}\r\nالوقت: {self.day()}\r\n",
        }

    def directory(self):
        return {
            "ObjectDN": f"CN={self.person()},OU={self.pick(TEAMS)},OU=المستخدمون,DC=example,DC=qa",
            "displayName": self.person(),
            "description": f"{self.pick(TEAMS)} – {self.pick(ROLES)} – تحويلة {self.number()}",
            "whenChanged": self.day(),
        }

    def browsed(self):
        host, query, agent = self.pick(HOSTS), f"{self.pick(SUBJECTS)} {self.pick(EXTRA)}".strip(), self.pick(AGENTS)
        coded, folder = quote(query), quote(self.pick(FOLDERS).replace("\\", "/"))
        return self.pick(
            (
                {
                    "line": f'10.1.2.{self.r.randint(1, 250)} - {self.pick(LATIN)} [30/Dec/2026:08:14:37 +0300] '
                    f'"GET /{folder}/{coded}.pdf HTTP/1.1" 200 5120 "https://{host}/" "{agent}"'
                },
                {
                    "cs-host": host,
                    "c-uri": f"https://{host}/search?q={coded}&hl=ar&dir=rtl",
                    "cs-user-agent": agent,
                    "c-ip": "10.1.2.3",
                },
                {
                    "url.original": f"https://{host}/ar/{folder}?title={query}&utm_source=نشرة",
                    "user_agent.original": agent,
                },
                {"QueryName": host, "QueryStatus": "0"},
                {
                    "c-uri": f"https://ar.wikipedia.org/wiki/{quote(self.pick(FIRST))}_{quote(self.pick(LAST))}",
                    "cs-user-agent": agent,
                },
                {"c-uri": f"https://example.sharepoint.com/sites/HR/{folder}/{coded}%E2%80%8F.docx?web=1"},
                {"c-uri": f"https://maps.example.com/?q=25.2854,51.5310&place={quote('الدوحة، قطر')}"},
            )
        )

    def mailed(self):
        subject = self.pick(("", "RE: ", "FW: ", "رد: ", "تحويل: ", "\u200fRe: ", "پاسخ: ")) + self.name()
        data = base64.b64encode(subject.encode()).decode()
        return self.pick(
            (
                {
                    "Subject": f"=?utf-8?B?{data}?=",
                    "From": f"{self.person()} <{self.pick(LATIN)}@example.com>",
                    "To": f'"{self.person()}" <a@example.qa>',
                },
                {
                    "SenderFromAddress": f"{self.pick(LATIN)}@example.com",
                    "Subject": subject,
                    "AttachmentNames": f"{self.document()}; {self.picture()}",
                },
                {
                    "MessageSubject": subject,
                    "DirectionalityHtml": f"<div dir=rtl>{subject}&nbsp;&rlm;({self.r.randint(1, 99)})&lrm;</div>",
                },
                {
                    "line": f"postfix/cleanup[312]: 4F1: warning: header Subject: "
                    f"=?UTF-8?Q?{quote(subject).replace('%', '=').replace('=20', '_')}?= from mx[10.1.2.3]"
                },
            )
        )

    def chatted(self):
        return {
            "message": self.pick(
                (
                    f"\u2068{self.person()}\u2069 أضاف \u2068{self.person()}\u2069 إلى المجموعة",
                    f"\u200f{self.person()}: تم الاستلام ✅ شكراً ❤\ufe0f",
                    "\u200eالرسائل والمكالمات مشفرة تمامًا بين الطرفين.",
                    f"[{self.day()}] {self.person()}: \u200eتم إرفاق صورة",
                    f"👨\u200d👩\u200d👧\u200d👦 عائلة {self.pick(LAST)} 🇶🇦",
                    f"اتصل بي \u202a+974 5{self.r.randint(100, 999)} {self.r.randint(1000, 9999)}\u202c",
                    f"@{self.pick(LATIN)}\u200f راجع الملف {self.document()}",
                    f"السعر\u00a0: {self.number()}\u00a0ر.ق",
                    f"Bonjour {self.pick(FIRST)}\u00a0! La réunion est à 14\u00a0h\u00a0: "
                    f"«\u00a0{self.pick(SUBJECTS)}\u00a0»",
                )
            )
        }

    def business(self):
        return self.pick(
            (
                {
                    "app": "SAP",
                    "text": f"مستند {self.number()} تم ترحيله بواسطة {self.account()} بتاريخ {self.day()}",
                    "amount": f"{self.number()}٫٥٠ ر.س.",
                },
                {
                    "app": "backup",
                    "job": f"نسخة {self.pick(TEAMS)}",
                    "status": f"Completed {self.day()}",
                    "path": self.path(""),
                },
                {
                    "DocumentName": self.document(),
                    "PrinterName": f"طابعة {self.pick(TEAMS)}",
                    "Param3": self.account(),
                    "Pages": self.number(),
                },
                {
                    "query": f"الاستعلام: جدول الموظفين، الاسم = N'{self.person()}' AND سنة >= 2026",
                    "db": "HR",
                    "user": self.pick(LATIN),
                },
                {
                    "ThreatName": "None",
                    "ScannedPath": self.path(self.document()),
                    "Message": f"انتهى الفحص في {self.day()}",
                },
                {
                    "SSID": f"واي فاي {self.pick(TEAMS)}",
                    "device": f"iPhone الخاص بـ {self.pick(FIRST)}",
                    "vendor": "Apple",
                },
                {
                    "calendar": f"{self.day()} – {self.day()}",
                    "title": f"اجتماع {self.pick(TEAMS)} (Teams)",
                    "room": f"القاعة {self.number()}",
                },
                {
                    "error": f"خطأ 0x8007{self.r.randint(1000, 9999)}: تعذّر الوصول إلى {self.path(self.document())}",
                    "version": "الإصدار ١٠٫٠٫٢٦٣٠٠",
                },
                {
                    "shareName": f"\\\\*\\{self.pick(TEAMS)}",
                    "relativeTargetName": f"{self.pick(FOLDERS)}\\{self.document()}",
                    "user": self.account(),
                },
            )
        )

    KINDS = (
        opened_document,
        saved_file,
        installer,
        copied,
        administered,
        signed_in,
        directory,
        browsed,
        mailed,
        chatted,
        business,
    )

    def events(self, count):
        """(kind, event). Each event is stored in one of the 4 ways that logs store text."""
        for n in range(count):
            kind = self.KINDS[n % len(self.KINDS)]
            event = kind(self)
            way = n // len(self.KINDS) % 4
            if way == 1:  # one line of JSON inside a text field
                event = {"message": json.dumps(event, ensure_ascii=False)}
            elif way == 2:  # the same with \\u codes
                event = {"event.original": json.dumps(event)}
            elif way == 3:  # key=value, as many appliances write
                event = {"line": " ".join(f'{k}="{v}"' for k, v in event.items())}
            yield kind.__name__, event


def measure(count=20_000, seed=SEED):
    """({(check, severity): events}, {check: [(kind, text)]})"""
    from sarab.scan import scan

    alarms, examples, known = collections.Counter(), collections.defaultdict(list), {}
    for kind, event in Maker(seed).events(count):
        found = {}
        for f in scan([("event", event)], known=known).findings:
            found.setdefault(f.check, f)
        for check, f in found.items():
            alarms[check, f.severity] += 1
            examples[check].append((kind, f.text))
    return alarms, examples


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=20_000)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--write")
    a = ap.parse_args()
    if a.write:
        with open(a.write, "w", encoding="utf-8", newline="\n") as out:
            for _, event in Maker(a.seed).events(a.count):
                out.write(json.dumps(event, ensure_ascii=False) + "\n")
        return
    alarms, examples = measure(a.count, a.seed)
    for (check, severity), n in alarms.most_common():
        print(f"{n:6} {check:26} {severity}")
        for kind, text in examples[check][: a.show]:
            print(f"         {kind:16} {ascii(text)[:230]}")
    from sarab.checks import CHECKS

    quiet = [c.id for c in CHECKS if not any(check == c.id for check, _ in alarms)]
    print(f"\n{alarms.total()} false alarms in {a.count} events. Quiet: {', '.join(quiet)}")


if __name__ == "__main__":
    main()
