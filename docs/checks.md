# Sarab's checks

Made from the code by `python tools/build_docs.py`: do not edit by hand.

Severity: **high** means the text is very likely a trick; **medium** means it is unusual and worth a look; **low** is often normal.

## Log checks (19)

`sarab scan`, `sarab watch` and the web page run these.

| Check | Id | Severity | ATT&CK |
|---|---|---|---|
| [Direction character in a program name](#direction-character-in-a-program-name) | `direction-in-program` | high | T1036.002 |
| [Text forced to display backwards](#text-forced-to-display-backwards) | `override` | high | T1036.002 |
| [Hidden character inside a word](#hidden-character-inside-a-word) | `hidden-in-word` | high | T1027.010 |
| [File ending pushed out of view](#file-ending-pushed-out-of-view) | `padded-extension` | high | T1036 |
| [Codes that rewrite the terminal](#codes-that-rewrite-the-terminal) | `terminal-codes` | high | T1564 |
| [Invisible message](#invisible-message) | `invisible-tags` | high | AML.T0051 |
| [Lookalike letters from another alphabet](#lookalike-letters-from-another-alphabet) | `lookalike-letters` | medium | T1036 |
| [Arabic digit inside a Latin word](#arabic-digit-inside-a-latin-word) | `digit-in-word` | medium | T1036 |
| [Foreign mark inside a Latin word](#foreign-mark-inside-a-latin-word) | `marks-in-word` | medium | T1027.010 |
| [Port or address in Arabic or other digits](#port-or-address-in-arabic-or-other-digits) | `arabic-port` | medium | T1027 |
| [Wide characters in a command or address](#wide-characters-in-a-command-or-address) | `wide-characters` | medium | T1027.010 |
| [Unusual dash in a PowerShell command](#unusual-dash-in-a-powershell-command) | `odd-dash` | medium | T1027.010 |
| [Name disguised as a known program or folder](#name-disguised-as-a-known-program-or-folder) | `imitates-program` | high | T1036.005 |
| [Sign that looks like a slash, dot, colon or dash](#sign-that-looks-like-a-slash-dot-colon-or-dash) | `disguised-sign` | medium | T1027.010 |
| [Unusual space in a command](#unusual-space-in-a-command) | `odd-space` | medium | T1027.010 |
| [Direction character with no Arabic text](#direction-character-with-no-arabic-text) | `direction-without-arabic` | medium | T1036.002 |
| [Line that overwrites itself](#line-that-overwrites-itself) | `overwritten-line` | medium | T1564 |
| [Names may appear swapped in a copy that deletes](#names-may-appear-swapped-in-a-copy-that-deletes) | `swapped-names` | low | T1036 |
| [Web address that imitates another one](#web-address-that-imitates-another-one) | `fake-domain` | medium | T1583.001 |

### Direction character in a program name

`direction-in-program`, **high**, [T1036.002 Masquerading: Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/)

A hidden character changes the order the name is drawn in, so a program can look like a document.

**What to do:** Treat the file as a program, not a document. Find where it came from (email, download), check its hash, and look for other files with the same name.

<div dir="rtl" lang="ar">

**رمز اتجاه مخفي داخل اسم برنامج**: رمز مخفي يغيّر ترتيب عرض الاسم، فقد يظهر البرنامج كأنه مستند.

**ماذا تفعل:** تعامل مع الملف كبرنامج لا كمستند. ابحث عن مصدره (بريد أو تنزيل)، وافحص بصمته، وابحث عن ملفات أخرى بالاسم نفسه.

</div>

### Text forced to display backwards

`override`, **high**, [T1036.002 Masquerading: Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/)

U+202E or U+202D forces letters to be drawn in a chosen order. Normal Arabic typing does not need them.

**What to do:** Read the text in its stored order (the [U+...] view). Ask who wrote it: normal typing does not produce this.

<div dir="rtl" lang="ar">

**نص مُجبَر على الظهور بالعكس**: الرمزان U+202E و U+202D يفرضان ترتيبًا معيّنًا للحروف، والكتابة العربية العادية لا تحتاج إليهما.

**ماذا تفعل:** اقرأ النص بترتيبه المخزّن (عرض [U+...]). اسأل من كتبه: الكتابة العادية لا تنتج هذا.

</div>

### Hidden character inside a word

`hidden-in-word`, **high**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

An invisible character splits a Latin word. It looks normal, but searches and rules for the word miss it.

**What to do:** Search again for the word without the hidden character. The rule that should have caught it may have been dodged on purpose.

<div dir="rtl" lang="ar">

**رمز مخفي داخل كلمة**: رمز غير مرئي يقسم كلمة لاتينية. تبدو طبيعية، لكن البحث والقواعد لا تتعرّف عليها.

**ماذا تفعل:** ابحث مجددًا عن الكلمة دون الرمز المخفي. ربما تم تجاوز القاعدة التي كان يجب أن تكتشفها عمدًا.

</div>

### File ending pushed out of view

`padded-extension`, **high**, [T1036 Masquerading](https://attack.mitre.org/techniques/T1036/)

A long blank gap, or a character that ends the text early, hides the real file ending, so only the harmless-looking part is visible.

**What to do:** Look at the real file ending after the gap. Treat it by that ending, and check how the file arrived.

<div dir="rtl" lang="ar">

**امتداد الملف مدفوع خارج الشاشة**: فراغ طويل، أو رمز ينهي النص مبكرًا، يخفي الامتداد الحقيقي، فلا يظهر إلا الجزء الذي يبدو آمنًا.

**ماذا تفعل:** انظر إلى الامتداد الحقيقي بعد الفراغ، وتعامل مع الملف على أساسه، وتحقّق من طريقة وصوله.

</div>

### Codes that rewrite the terminal

`terminal-codes`, **high**, [T1564 Hide Artifacts](https://attack.mitre.org/techniques/T1564/)

These codes can erase or hide part of the line when the log is viewed in a terminal.

**What to do:** Do not trust what the terminal showed. Read the line with Sarab or a hex viewer to see the whole command.

<div dir="rtl" lang="ar">

**رموز تعيد كتابة شاشة الطرفية**: هذه الرموز قد تمسح جزءًا من السطر أو تخفيه عند عرض السجل في الطرفية.

**ماذا تفعل:** لا تثق بما عرضته الطرفية. اقرأ السطر بسراب أو بعارض سداسي عشري لترى الأمر كاملًا.

</div>

### Invisible message

`invisible-tags`, **high**, [AML.T0051 LLM Prompt Injection (MITRE ATLAS)](https://atlas.mitre.org/techniques/AML.T0051)

A row of unseen characters can carry a whole hidden message. AI tools may read it even when people can't.

**What to do:** Decode the hidden message before any AI tool reads this text. Check whether an AI assistant already acted on it.

<div dir="rtl" lang="ar">

**رسالة غير مرئية**: صف من الرموز غير المرئية قد يحمل رسالة مخفية كاملة، وقد تقرؤها أدوات الذكاء الاصطناعي دون أن يراها الناس.

**ماذا تفعل:** فكّ الرسالة المخفية قبل أن تقرأ أي أداة ذكاء اصطناعي هذا النص، وتحقّق إن كان مساعد ذكي قد نفّذ ما فيها.

</div>

### Lookalike letters from another alphabet

`lookalike-letters`, **medium**, [T1036 Masquerading](https://attack.mitre.org/techniques/T1036/)

A Latin word contains a letter from another alphabet, or a fancy version of a letter, that looks the same.

**What to do:** Compare the name with the real one letter by letter. A lookalike name of a system program or domain is a strong sign of an attack.

<div dir="rtl" lang="ar">

**حروف متشابهة من أبجدية أخرى**: كلمة لاتينية تحتوي على حرف من أبجدية أخرى، أو على شكل مزخرف من الحرف، يبدو مثله.

**ماذا تفعل:** قارن الاسم بالاسم الحقيقي حرفًا حرفًا. تقليد اسم برنامج نظام أو نطاق علامة قوية على هجوم.

</div>

### Arabic digit inside a Latin word

`digit-in-word`, **medium**, [T1036 Masquerading](https://attack.mitre.org/techniques/T1036/)

Some Arabic digits look like letters, for example ٥ and o.

**What to do:** Write the name with Latin letters and search for that. Check whether it imitates a known program.

<div dir="rtl" lang="ar">

**رقم عربي داخل كلمة لاتينية**: بعض الأرقام العربية تشبه الحروف اللاتينية، مثل ٥ والحرف o.

**ماذا تفعل:** اكتب الاسم بالحروف اللاتينية وابحث عنه، وتحقّق إن كان يقلّد برنامجًا معروفًا.

</div>

### Foreign mark inside a Latin word

`marks-in-word`, **medium**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

Tatweel, a vowel mark or a similar sign splits a Latin word, so searches and rules for the word miss it.

**What to do:** Remove the mark and search for the plain word. Tatweel has no reason to be inside a Latin word.

<div dir="rtl" lang="ar">

**علامة من كتابة أخرى داخل كلمة لاتينية**: تطويل أو حركة أو علامة مشابهة تقسم كلمة لاتينية، فلا يتعرّف عليها البحث ولا القواعد.

**ماذا تفعل:** احذف العلامة وابحث عن الكلمة المجردة. لا سبب لوجود التطويل داخل كلمة لاتينية.

</div>

### Port or address in Arabic or other digits

`arabic-port`, **medium**, [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)

Some programs read these digits as normal numbers, but a search for the normal number misses them.

**What to do:** Convert the digits to 0-9 and search for that port or address in your network logs.

<div dir="rtl" lang="ar">

**منفذ أو عنوان بأرقام عربية أو غيرها**: بعض البرامج تقرأ الأرقام العربية وغيرها كأرقام عادية، لكن البحث عن الرقم العادي لا يجدها.

**ماذا تفعل:** حوّل الأرقام إلى 0-9 وابحث عن ذلك المنفذ أو العنوان في سجلات الشبكة.

</div>

### Wide characters in a command or address

`wide-characters`, **medium**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

Some Windows programs quietly turn wide characters into normal ones. Rules see them as different.

**What to do:** Convert the wide characters to normal ones and search again. Check the address in your proxy and DNS logs.

<div dir="rtl" lang="ar">

**حروف عريضة داخل أمر أو عنوان**: بعض برامج ويندوز تحوّل الحروف العريضة إلى عادية دون تنبيه، بينما تراها القواعد مختلفة.

**ماذا تفعل:** حوّل الحروف العريضة إلى عادية وابحث مجددًا، وتحقّق من العنوان في سجلات البروكسي و DNS.

</div>

### Unusual dash in a PowerShell command

`odd-dash`, **medium**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

PowerShell accepts long dashes as a normal dash. A rule that searches for the normal one can miss it.

**What to do:** Replace the long dash with a normal one and check the PowerShell command again, for example for -enc.

<div dir="rtl" lang="ar">

**شرطة غير معتادة في أمر PowerShell**: يقبل PowerShell الشرطات الطويلة كأنها عادية، وقد لا تكتشفها القواعد التي تبحث عن الشرطة العادية.

**ماذا تفعل:** استبدل الشرطة الطويلة بشرطة عادية وافحص أمر PowerShell مجددًا، مثلًا بحثًا عن -enc.

</div>

### Name disguised as a known program or folder

`imitates-program`, **high**, [T1036.005 Masquerading: Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/)

The word looks like the name of a program that attackers use or imitate, or of a Windows folder, but it is stored with different characters. Searches and rules for the real name miss it.

**What to do:** Search for the real name the finding shows. Check the path, signature and hash of the file, and who ran it.

<div dir="rtl" lang="ar">

**اسم متنكّر كبرنامج أو مجلد معروف**: تبدو الكلمة كاسم برنامج يستخدمه المهاجمون أو يقلّدونه، أو كمجلد من مجلدات ويندوز، لكنها مخزّنة برموز مختلفة، فلا يجدها البحث ولا القواعد الخاصة بالاسم الحقيقي.

**ماذا تفعل:** ابحث عن الاسم الحقيقي الذي تعرضه النتيجة، وافحص مسار الملف وتوقيعه وبصمته ومن شغّله.

</div>

### Sign that looks like a slash, dot, colon or dash

`disguised-sign`, **medium**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

A command, path or address contains a sign from another part of Unicode that looks like the normal one. Some programs turn it into the normal one; rules see it as different.

**What to do:** Replace the sign with the normal one and read the command, path or address again.

<div dir="rtl" lang="ar">

**علامة تشبه الشرطة أو النقطة أو النقطتين**: يحتوي أمر أو مسار أو عنوان على علامة تشبه العلامة العادية. بعض البرامج تحوّلها إلى العادية، بينما تراها القواعد مختلفة.

**ماذا تفعل:** استبدل العلامة بالعلامة العادية واقرأ الأمر أو المسار أو العنوان من جديد.

</div>

### Unusual space in a command

`odd-space`, **medium**, [T1027.010 Obfuscated Files or Information: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)

This space is not the one from the space bar. It looks the same, but a rule that expects a normal space does not match.

**What to do:** Replace the space with a normal one and search again. Copying from a web page can also cause this.

<div dir="rtl" lang="ar">

**مسافة غير معتادة في أمر**: هذه المسافة ليست مسافة لوحة المفاتيح. تبدو مثلها، لكن القاعدة التي تتوقع مسافة عادية لا تطابقها.

**ماذا تفعل:** استبدل المسافة بمسافة عادية وابحث من جديد. قد يسبب النسخ من صفحة ويب ذلك أيضًا.

</div>

### Direction character with no Arabic text

`direction-without-arabic`, **medium**, [T1036.002 Masquerading: Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/)

Direction characters are normal next to Arabic or Hebrew. Here there is none, so it has no clear reason to be there.

**What to do:** Read the stored order. If nothing explains the character, treat it like a reversed name.

<div dir="rtl" lang="ar">

**رمز اتجاه دون نص عربي**: رموز الاتجاه طبيعية مع العربية أو العبرية، لكن لا يوجد هنا نص منهما، فلا سبب واضح لوجودها.

**ماذا تفعل:** اقرأ الترتيب المخزّن. إن لم يوجد سبب للرمز، فتعامل معه كاسم معكوس.

</div>

### Line that overwrites itself

`overwritten-line`, **medium**, [T1564 Hide Artifacts](https://attack.mitre.org/techniques/T1564/)

A carriage return in the middle makes a terminal draw the end of the line over the beginning.

**What to do:** Look at the part before the carriage return: that is what the terminal hid.

<div dir="rtl" lang="ar">

**سطر يكتب فوق نفسه**: رمز الرجوع في منتصف السطر يجعل الطرفية تعرض نهايته فوق بدايته.

**ماذا تفعل:** انظر إلى الجزء الذي يسبق رمز الرجوع: هذا ما أخفته الطرفية.

</div>

### Names may appear swapped in a copy that deletes

`swapped-names`, **low**, [T1036 Masquerading](https://attack.mitre.org/techniques/T1036/)

Two Arabic names side by side are drawn right to left, so source and destination can look swapped. This command also deletes files in one of them, so mixing them up can wipe a folder.

**What to do:** Check the real order of source and destination in the stored text before acting on it.

<div dir="rtl" lang="ar">

**قد تظهر الأسماء معكوسة في نسخ يحذف الملفات**: اسمان عربيان متجاوران يُعرضان من اليمين إلى اليسار، فقد يبدو المصدر والوجهة معكوسين. وهذا الأمر يحذف ملفات من أحدهما، فقد يؤدي الخلط بينهما إلى مسح مجلد كامل.

**ماذا تفعل:** تحقّق من الترتيب الحقيقي للمصدر والوجهة في النص المخزّن قبل أي إجراء.

</div>

### Web address that imitates another one

`fake-domain`, **medium**, [T1583.001 Acquire Infrastructure: Domains](https://attack.mitre.org/techniques/T1583/001/)

The name mixes Latin letters with Greek or Cyrillic ones, or uses only letters that look Latin. Logs often store it as xn--..., so it looks harmless until it is decoded.

**What to do:** Decode the name (the finding shows how it reads) and compare it with the real one. Block it at the proxy or DNS, and find who else visited it.

<div dir="rtl" lang="ar">

**عنوان ويب يقلّد عنوانًا آخر**: يخلط الاسم حروفًا لاتينية بحروف يونانية أو سيريلية، أو يستخدم حروفًا تشبه اللاتينية فقط. تخزّنه السجلات غالبًا بصيغة xn--، فيبدو عاديًا حتى يُفك ترميزه.

**ماذا تفعل:** فكّ ترميز الاسم (تُظهر النتيجة كيف يُقرأ) وقارنه بالاسم الحقيقي، واحظره في البروكسي أو DNS، وابحث عمّن زاره أيضًا.

</div>

## Source code checks (9)

`sarab code` and the GitHub Action run these.

| Check | Id | Severity | ATT&CK |
|---|---|---|---|
| [Direction control in source code](#direction-control-in-source-code) | `code-direction-control` | high | T1195.001 |
| [Invisible character in source code](#invisible-character-in-source-code) | `code-invisible` | high | T1195.001 |
| [Lookalike letters in a name](#lookalike-letters-in-a-name) | `code-lookalike` | medium | T1195.001 |
| [Hidden message for AI tools](#hidden-message-for-ai-tools) | `code-hidden-message` | high | AML.T0051 |
| [Instruction that the page does not show](#instruction-that-the-page-does-not-show) | `code-hidden-instruction` | medium | AML.T0051 |
| [Order to an AI assistant in a comment](#order-to-an-ai-assistant-in-a-comment) | `code-comment-instruction` | low | AML.T0051 |
| [Terminal codes in source code](#terminal-codes-in-source-code) | `code-terminal-codes` | high | T1564 |
| [Direction mark with no right-to-left text](#direction-mark-with-no-right-to-left-text) | `code-direction-mark` | medium | T1195.001 |
| [File name that is not what it looks like](#file-name-that-is-not-what-it-looks-like) | `code-file-name` | high | T1036.002 |

### Direction control in source code

`code-direction-control`, **high**, [T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)

A direction override or isolate makes this line display in a different order from how it runs (Trojan Source, CVE-2021-42574). A reviewer can approve code that does something else.

**What to do:** Open the file in an editor that shows hidden characters (VS Code does) and read the line in its stored order. Do not merge it until the character is removed or clearly explained.

<div dir="rtl" lang="ar">

**رمز تحكم بالاتجاه داخل الشيفرة**: رمز تجاوز أو عزل للاتجاه يجعل السطر يظهر بترتيب يختلف عن طريقة تنفيذه (هجوم Trojan Source). قد يوافق المراجع على شيفرة تفعل شيئًا آخر.

**ماذا تفعل:** افتح الملف في محرر يُظهر الرموز المخفية (مثل VS Code) واقرأ السطر بترتيبه المخزّن، ولا تدمجه حتى يُحذف الرمز أو يُشرح سببه بوضوح.

</div>

### Invisible character in source code

`code-invisible`, **high**, [T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)

An invisible character can hide inside a name or string, so two names that look the same are different, or a check compares against something you cannot see.

**What to do:** Remove the character, then search the project for names that only differ by it. Check who added the line.

<div dir="rtl" lang="ar">

**رمز غير مرئي داخل الشيفرة**: قد يختبئ رمز غير مرئي داخل اسم أو نص، فيبدو اسمان متطابقين وهما مختلفان، أو تتم المقارنة بشيء لا تراه.

**ماذا تفعل:** احذف الرمز، ثم ابحث في المشروع عن أسماء لا تختلف إلا به، وتحقّق ممن أضاف السطر.

</div>

### Lookalike letters in a name

`code-lookalike`, **medium**, [T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)

A word uses letters of another alphabet, or styled ones, that look like Latin letters (CVE-2021-42694), so a name can imitate another one.

**What to do:** Rewrite the name with Latin letters only, and check whether another name in the project looks the same.

<div dir="rtl" lang="ar">

**حروف متشابهة داخل اسم**: كلمة تستخدم حروفًا من أبجدية أخرى أو حروفًا مزخرفة تشبه الحروف اللاتينية، فقد يقلّد اسمٌ اسمًا آخر.

**ماذا تفعل:** أعد كتابة الاسم بحروف لاتينية فقط، وتحقّق إن كان في المشروع اسم آخر يبدو مثله.

</div>

### Hidden message for AI tools

`code-hidden-message`, **high**, [AML.T0051 LLM Prompt Injection (MITRE ATLAS)](https://atlas.mitre.org/techniques/AML.T0051)

A row of characters that people cannot see spells out text. AI coding assistants can read and follow it.

**What to do:** Decode the hidden text before an AI assistant reads the file. Remove it, and check what assistants did in this project since it was added.

<div dir="rtl" lang="ar">

**رسالة مخفية لأدوات الذكاء الاصطناعي**: صف من الرموز التي لا يراها الناس يكتب نصًا، لكن مساعدي البرمجة بالذكاء الاصطناعي يقرؤونه وقد ينفذونه.

**ماذا تفعل:** فكّ النص المخفي قبل أن يقرأ مساعد ذكاء اصطناعي الملف، واحذفه، وتحقّق مما فعلته المساعدات في المشروع منذ إضافته.

</div>

### Instruction that the page does not show

`code-hidden-instruction`, **medium**, [AML.T0051 LLM Prompt Injection (MITRE ATLAS)](https://atlas.mitre.org/techniques/AML.T0051)

A comment or a hidden part of a page tells an AI assistant what to do. People who read the finished page never see it.

**What to do:** Read the comment in the stored file, not in the finished page. Remove it if it tells an AI assistant what to do, and find out who added it.

<div dir="rtl" lang="ar">

**تعليمات لا تُظهرها الصفحة**: تعليق أو جزء مخفي من الصفحة يخبر مساعد ذكاء اصطناعي بما يفعله، ولا يراه من يقرأ الصفحة النهائية.

**ماذا تفعل:** اقرأ التعليق في الملف المخزّن لا في الصفحة النهائية، واحذفه إن كان يخبر مساعد ذكاء اصطناعي بما يفعله، واعرف من أضافه.

</div>

### Order to an AI assistant in a comment

`code-comment-instruction`, **low**, [AML.T0051 LLM Prompt Injection (MITRE ATLAS)](https://atlas.mitre.org/techniques/AML.T0051)

A comment, or a value in a data file, tells an AI assistant to ignore its instructions or to keep something from the reviewer. An assistant that reads the project may do it.

**What to do:** Read the comment and find out who added it. A test or a text about AI security can have such words for a good reason. If it has none, remove it before an AI assistant works on this project.

<div dir="rtl" lang="ar">

**أمر لمساعد ذكاء اصطناعي داخل تعليق**: تعليق أو قيمة في ملف بيانات تطلب من مساعد ذكاء اصطناعي تجاهل تعليماته أو إخفاء شيء عن المراجع، وقد ينفّذها مساعد يقرأ المشروع.

**ماذا تفعل:** اقرأ التعليق واعرف من أضافه. قد يكون له سبب مقبول في اختبار أو نص عن أمن الذكاء الاصطناعي، وإلا فاحذفه قبل أن يعمل مساعد ذكاء اصطناعي على المشروع.

</div>

### Terminal codes in source code

`code-terminal-codes`, **high**, [T1564 Hide Artifacts](https://attack.mitre.org/techniques/T1564/)

A raw escape, backspace or return character can hide or rewrite part of the file when it is shown in a terminal, for example in a diff or with cat.

**What to do:** View the file with a hex viewer or Sarab, not in a terminal. Write the escape as \x1b or \033 instead of the raw character.

<div dir="rtl" lang="ar">

**رموز طرفية داخل الشيفرة**: رمز الهروب أو المسح أو الرجوع الخام قد يخفي جزءًا من الملف أو يعيد كتابته عند عرضه في الطرفية، مثل أوامر diff و cat.

**ماذا تفعل:** اعرض الملف بعارض سداسي عشري أو بسراب لا في الطرفية، واكتب رمز الهروب بصيغة \x1b أو \033 بدل الرمز الخام.

</div>

### Direction mark with no right-to-left text

`code-direction-mark`, **medium**, [T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)

A left-to-right or right-to-left mark inside a Latin word, or on a line with no Arabic or Hebrew, has no clear reason to be there.

**What to do:** If the line has no reason for it, remove the mark. If it is part of a translation, move the text into a resource file.

<div dir="rtl" lang="ar">

**علامة اتجاه دون نص من اليمين لليسار**: علامة اتجاه داخل كلمة لاتينية أو في سطر لا يحتوي على عربية أو عبرية، فلا سبب واضح لوجودها.

**ماذا تفعل:** إن لم يكن للسطر سبب لها فاحذف العلامة. وإن كانت جزءًا من ترجمة فانقل النص إلى ملف موارد.

</div>

### File name that is not what it looks like

`code-file-name`, **high**, [T1036.002 Masquerading: Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/)

The name of the file has characters that hide, turn or imitate letters, or a second ending that makes it a program, so it looks like another file or another kind of file.

**What to do:** Do not open or run the file by its look. Rename it with plain letters, and check what kind of file it is.

<div dir="rtl" lang="ar">

**اسم ملف يختلف عمّا يبدو**: في اسم الملف رموز تخفي الحروف أو تعكسها أو تقلّدها، أو نهاية ثانية تجعله برنامجًا، فيبدو كأنه ملف آخر أو نوع آخر من الملفات.

**ماذا تفعل:** لا تفتح الملف ولا تشغّله اعتمادًا على شكله. أعد تسميته بحروف عادية وتحقّق من نوعه الحقيقي.

</div>
