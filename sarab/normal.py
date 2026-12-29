"""
Made-up everyday events from an Arabic-speaking office, used to count false alarms.
Some are hard on purpose: normal Arabic typing really does contain direction marks and joiners.
"""
from .tricks import BROWSER, linux, process, proxy, web

WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
EXCEL = "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE"
NOTEPAD = "C:\\Windows\\System32\\notepad.exe"
READER = "C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe"
DOCS = "C:\\Users\\huda\\Documents\\"


def _open(app, name):
    return process(app, f'"{app}" "{DOCS}{name}"')


def _file(name, app=WORD):
    return {"product": "windows", "category": "file_event", "Image": app, "TargetFilename": DOCS + name,
            "User": "LAB\\huda"}


NORMAL = [
    _open(WORD, "تقرير الاجتماع.docx"),
    _open(WORD, "خطة العمل ٢٠٢٦.docx"),
    _open(WORD, "رسالة إلى المدير\u200f.docx"),
    _open(WORD, "عقد الإيجار (نسخة 2).docx"),
    _open(WORD, "\u202bسيرة ذاتية - CV\u202c.docx"),
    _open(WORD, "\u2067محضر Meeting 12\u2069.docx"),
    _open(WORD, "می\u200cخواهم.docx"),
    _open(EXCEL, "ميزانية 2026.xlsx"),
    _open(EXCEL, "رواتب شهر ١٢.xlsx"),
    _open(EXCEL, "جدول\u200f Q4\u200f النهائي.xlsx"),
    _open(READER, "فاتورة ١٠٢٣.pdf"),
    _open(READER, "فاتورة رقم 1023\u200e.pdf"),
    _open(READER, "دليل المستخدم v2.pdf"),
    _open(NOTEPAD, "ملاحظات.txt"),
    _open(NOTEPAD, "كـــلمة.txt"),
    _file("تقرير الاجتماع.docx"),
    _file("عرض\u200f المبيعات.pptx"),
    _file("\u202bنموذج Form 7\u202c.pdf", READER),
    _file("صورة العائلة ٣.jpg", "C:\\Windows\\explorer.exe"),
    _file("بيانات_العملاء.csv", EXCEL),
    process("C:\\Windows\\System32\\Robocopy.exe", 'robocopy "D:\\الملفات" "E:\\نسخة احتياطية" /E'),
    process("C:\\Windows\\System32\\Robocopy.exe", "robocopy الصور الأرشيف /E"),
    process("C:\\Windows\\System32\\Robocopy.exe", 'robocopy "D:\\الوثائق" "E:\\نسخة احتياطية" /MIR'),
    process("C:\\Python312\\python.exe", "python report.py --year ٢٠٢٦"),
    process("C:\\Python312\\python.exe", 'python report.py --title "تقرير ٢٠٢٦"'),
    process("C:\\Python312\\python.exe", "python -m http.server 8000"),
    process("C:\\Program Files\\Git\\cmd\\git.exe", 'git commit -m "إصلاح خطأ في صفحة Login"'),
    process("C:\\Program Files\\7-Zip\\7z.exe", "7z a أرشيف.zip الوثائق"),
    process("C:\\Program Files\\المحاسب\\المحاسب.exe"),
    process("C:\\Program Files\\Quran\\Quran٣٠.exe"),
    process("C:\\Users\\huda\\Downloads\\تثبيت الطابعة\u200f.exe"),
    # other languages, symbols and emoji
    _open(WORD, "отчёт за декабрь.docx"),
    _open(WORD, "Résumé – final version.docx"),
    _open(WORD, "Ελληνικά 2026.docx"),
    _open(NOTEPAD, "family \U0001f468\u200d\U0001f469\u200d\U0001f467.txt"),
    _open(EXCEL, "売上ＡＢＣ.xlsx"),
    process("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            'powershell.exe -Command "Write-Output \'التقرير – النهائي\'"'),
    process("C:\\Windows\\System32\\curl.exe", "curl.exe https://example.com/تقرير.pdf -o تقرير.pdf"),
    # Linux
    linux("/usr/bin/cp", "cp /home/huda/تقرير.txt /backup/تقرير.txt"),
    linux("/usr/bin/tar", "tar czf أرشيف.tar.gz المستندات"),
    linux("/usr/bin/bash", "bash /home/huda/نسخ.sh"),
    linux("/usr/bin/printf", "printf '\x1b[32mتم\x1b[0m'"),
    linux("/usr/bin/python3", "python3 app.py --port 8080"),
    # web
    web(**{"cs-uri-query": "/search?q=%D8%AA%D9%82%D8%B1%D9%8A%D8%B1", "cs-user-agent": BROWSER}),
    web(**{"cs-uri-query": "/بحث?q=أخبار", "cs-user-agent": BROWSER}),
    web(**{"cs-uri-query": "/search?q=%D9%85%DB%8C%E2%80%8C%D8%AE%D9%88%D8%A7%D9%87%D9%85",
           "cs-user-agent": BROWSER}),
    web(**{"cs-uri-query": "/search?q=%E2%80%8F%D8%AA%D9%82%D8%B1%D9%8A%D8%B1+2026", "cs-user-agent": BROWSER}),
    proxy("https://example.com/files/%D9%81%D8%A7%D8%AA%D9%88%D8%B1%D8%A9.pdf"),
    proxy("https://example.com/%E2%80%AB%D8%AA%D9%82%D8%B1%D9%8A%D8%B1%E2%80%AC.pdf"),
    proxy("https://example.com/caf%C3%A9/menu?id=10"),
    proxy("https://example.com/setup-3.2.exe"),
]
