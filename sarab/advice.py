"""
For each check: the MITRE ATT&CK technique it points to, and what an analyst should do next,
in English and Arabic. The hidden message to AI tools is not in ATT&CK, so it points to MITRE ATLAS.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Advice:
    technique: str
    name: str
    url: str
    todo: str
    todo_ar: str


def _attack(tid, name):
    return tid, name, "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


RTLO = _attack("T1036.002", "Masquerading: Right-to-Left Override")
MASQUERADE = _attack("T1036", "Masquerading")
COMMAND = _attack("T1027.010", "Obfuscated Files or Information: Command Obfuscation")
OBFUSCATED = _attack("T1027", "Obfuscated Files or Information")
HIDE = _attack("T1564", "Hide Artifacts")
SUPPLY = _attack("T1195.001", "Supply Chain Compromise: Compromise Software Dependencies and Development Tools")
PROMPT = ("AML.T0051", "LLM Prompt Injection (MITRE ATLAS)", "https://atlas.mitre.org/techniques/AML.T0051")

ADVICE = {
    "direction-in-program": Advice(*RTLO,
        "Treat the file as a program, not a document. Find where it came from (email, download), check its hash, "
        "and look for other files with the same name.",
        "تعامل مع الملف كبرنامج لا كمستند. ابحث عن مصدره (بريد أو تنزيل)، وافحص بصمته، "
        "وابحث عن ملفات أخرى بالاسم نفسه."),
    "override": Advice(*RTLO,
        "Read the text in its stored order (the [U+...] view). Ask who wrote it: normal typing does not produce this.",
        "اقرأ النص بترتيبه المخزّن (عرض [U+...]). اسأل من كتبه: الكتابة العادية لا تنتج هذا."),
    "hidden-in-word": Advice(*COMMAND,
        "Search again for the word without the hidden character. The rule that should have caught it may have been "
        "dodged on purpose.",
        "ابحث مجددًا عن الكلمة دون الرمز المخفي. ربما تم تجاوز القاعدة التي كان يجب أن تكتشفها عمدًا."),
    "padded-extension": Advice(*MASQUERADE,
        "Look at the real file ending after the gap. Treat it by that ending, and check how the file arrived.",
        "انظر إلى الامتداد الحقيقي بعد الفراغ، وتعامل مع الملف على أساسه، وتحقّق من طريقة وصوله."),
    "terminal-codes": Advice(*HIDE,
        "Do not trust what the terminal showed. Read the line with Sarab or a hex viewer to see the whole command.",
        "لا تثق بما عرضته الطرفية. اقرأ السطر بسراب أو بعارض سداسي عشري لترى الأمر كاملًا."),
    "invisible-tags": Advice(*PROMPT,
        "Decode the hidden message before any AI tool reads this text. "
        "Check whether an AI assistant already acted on it.",
        "فكّ الرسالة المخفية قبل أن تقرأ أي أداة ذكاء اصطناعي هذا النص، وتحقّق إن كان مساعد ذكي قد نفّذ ما فيها."),
    "lookalike-letters": Advice(*MASQUERADE,
        "Compare the name with the real one letter by letter. A lookalike name of a system program or domain is a "
        "strong sign of an attack.",
        "قارن الاسم بالاسم الحقيقي حرفًا حرفًا. تقليد اسم برنامج نظام أو نطاق علامة قوية على هجوم."),
    "digit-in-word": Advice(*MASQUERADE,
        "Write the name with Latin letters and search for that. Check whether it imitates a known program.",
        "اكتب الاسم بالحروف اللاتينية وابحث عنه، وتحقّق إن كان يقلّد برنامجًا معروفًا."),
    "marks-in-word": Advice(*COMMAND,
        "Remove the mark and search for the plain word. Tatweel has no reason to be inside a Latin word.",
        "احذف العلامة وابحث عن الكلمة المجردة. لا سبب لوجود التطويل داخل كلمة لاتينية."),
    "arabic-port": Advice(*OBFUSCATED,
        "Convert the digits to 0-9 and search for that port or address in your network logs.",
        "حوّل الأرقام إلى 0-9 وابحث عن ذلك المنفذ أو العنوان في سجلات الشبكة."),
    "wide-characters": Advice(*COMMAND,
        "Convert the wide characters to normal ones and search again. Check the address in your proxy and DNS logs.",
        "حوّل الحروف العريضة إلى عادية وابحث مجددًا، وتحقّق من العنوان في سجلات البروكسي و DNS."),
    "odd-dash": Advice(*COMMAND,
        "Replace the long dash with a normal one and check the PowerShell command again, for example for -enc.",
        "استبدل الشرطة الطويلة بشرطة عادية وافحص أمر PowerShell مجددًا، مثلًا بحثًا عن -enc."),
    "imitates-program": Advice(*_attack("T1036.005", "Masquerading: Match Legitimate Resource Name or Location"),
        "Search for the real name the finding shows. Check the path, signature and hash of the file, and who ran it.",
        "ابحث عن الاسم الحقيقي الذي تعرضه النتيجة، وافحص مسار الملف وتوقيعه وبصمته ومن شغّله."),
    "disguised-sign": Advice(*COMMAND,
        "Replace the sign with the normal one and read the command, path or address again.",
        "استبدل العلامة بالعلامة العادية واقرأ الأمر أو المسار أو العنوان من جديد."),
    "odd-space": Advice(*COMMAND,
        "Replace the space with a normal one and search again. Copying from a web page can also cause this.",
        "استبدل المسافة بمسافة عادية وابحث من جديد. قد يسبب النسخ من صفحة ويب ذلك أيضًا."),
    "direction-without-arabic": Advice(*RTLO,
        "Read the stored order. If nothing explains the character, treat it like a reversed name.",
        "اقرأ الترتيب المخزّن. إن لم يوجد سبب للرمز، فتعامل معه كاسم معكوس."),
    "overwritten-line": Advice(*HIDE,
        "Look at the part before the carriage return: that is what the terminal hid.",
        "انظر إلى الجزء الذي يسبق رمز الرجوع: هذا ما أخفته الطرفية."),
    "fake-domain": Advice(*_attack("T1583.001", "Acquire Infrastructure: Domains"),
        "Decode the name (the finding shows how it reads) and compare it with the real one. Block it at the proxy "
        "or DNS, and find who else visited it.",
        "فكّ ترميز الاسم (تُظهر النتيجة كيف يُقرأ) وقارنه بالاسم الحقيقي، "
        "واحظره في البروكسي أو DNS، وابحث عمّن زاره أيضًا."),
    "code-direction-control": Advice(*SUPPLY,
        "Open the file in an editor that shows hidden characters (VS Code does) and read the line in its stored "
        "order. Do not merge it until the character is removed or clearly explained.",
        "افتح الملف في محرر يُظهر الرموز المخفية (مثل VS Code) واقرأ السطر بترتيبه المخزّن، "
        "ولا تدمجه حتى يُحذف الرمز أو يُشرح سببه بوضوح."),
    "code-invisible": Advice(*SUPPLY,
        "Remove the character, then search the project for names that only differ by it. Check who added the line.",
        "احذف الرمز، ثم ابحث في المشروع عن أسماء لا تختلف إلا به، وتحقّق ممن أضاف السطر."),
    "code-lookalike": Advice(*SUPPLY,
        "Rewrite the name with Latin letters only, and check whether another name in the project looks the same.",
        "أعد كتابة الاسم بحروف لاتينية فقط، وتحقّق إن كان في المشروع اسم آخر يبدو مثله."),
    "code-hidden-message": Advice(*PROMPT,
        "Decode the hidden text before an AI assistant reads the file. Remove it, and check what assistants did "
        "in this project since it was added.",
        "فكّ النص المخفي قبل أن يقرأ مساعد ذكاء اصطناعي الملف، واحذفه، "
        "وتحقّق مما فعلته المساعدات في المشروع منذ إضافته."),
    "code-hidden-instruction": Advice(*PROMPT,
        "Read the comment in the stored file, not in the finished page. Remove it if it tells an AI assistant what "
        "to do, and find out who added it.",
        "اقرأ التعليق في الملف المخزّن لا في الصفحة النهائية، واحذفه إن كان يخبر مساعد ذكاء اصطناعي بما يفعله، "
        "واعرف من أضافه."),
    "code-comment-instruction": Advice(*PROMPT,
        "Read the comment and find out who added it. A test or a text about AI security can have such words for a good "
        "reason. If it has none, remove it before an AI assistant works on this project.",
        "اقرأ التعليق واعرف من أضافه. قد يكون له سبب مقبول في اختبار أو نص عن أمن الذكاء الاصطناعي، وإلا فاحذفه "
        "قبل أن يعمل مساعد ذكاء اصطناعي على المشروع."),
    "code-file-name": Advice(*RTLO,
        "Do not open or run the file by its look. Rename it with plain letters, and check what kind of file it is.",
        "لا تفتح الملف ولا تشغّله اعتمادًا على شكله. أعد تسميته بحروف عادية وتحقّق من نوعه الحقيقي."),
    "code-terminal-codes": Advice(*HIDE,
        "View the file with a hex viewer or Sarab, not in a terminal. Write the escape as \\x1b or \\033 instead "
        "of the raw character.",
        "اعرض الملف بعارض سداسي عشري أو بسراب لا في الطرفية، واكتب رمز الهروب بصيغة \\x1b أو \\033 بدل الرمز الخام."),
    "code-direction-mark": Advice(*SUPPLY,
        "If the line has no reason for it, remove the mark. If it is part of a translation, move the text into "
        "a resource file.",
        "إن لم يكن للسطر سبب لها فاحذف العلامة. وإن كانت جزءًا من ترجمة فانقل النص إلى ملف موارد."),
    "swapped-names": Advice(*MASQUERADE,
        "Check the real order of source and destination in the stored text before acting on it.",
        "تحقّق من الترتيب الحقيقي للمصدر والوجهة في النص المخزّن قبل أي إجراء."),
}
