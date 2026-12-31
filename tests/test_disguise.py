"""
Tricks nobody chose: instead of examples written by hand, these tests try every character in Unicode,
and Unicode's and Windows' own lists of lookalikes. The harmless texts are words people really write.
"""
import unicodedata
import unittest

from sarab import disguise
from sarab.display import on_screen, reveal
from sarab.scan import check_text

EVERY = [chr(c) for c in range(0x80, 0x110000) if unicodedata.category(chr(c)) not in ("Cn", "Co", "Cs")]


def missed(make, characters):
    return [ch for ch in characters if not check_text(make(ch))]


def named(characters):
    return [f"U+{ord(c):04X} {unicodedata.name(c, '?')}" for c in characters[:10]]


class EveryCharacterTests(unittest.TestCase):
    def test_any_character_put_inside_a_known_name(self):
        """149,000 characters, tried directly on the check because the whole scanner would take minutes."""
        left = [ch for ch in EVERY if not disguise.imitates(f"power{ch}shell -enc A")]
        self.assertEqual(named(left), [])

    def test_any_character_in_place_of_a_letter_in_a_known_name(self):
        letters = [ch for ch in EVERY if unicodedata.category(ch)[0] in "LNPS"]
        left = [ch for ch in letters if not disguise.imitates(f"powersh{ch}ll -enc A")]
        self.assertEqual(named(missed(lambda c: f"powersh{c}ll -enc A", left)), [])

    def test_every_invisible_character_in_a_word_nobody_knows(self):
        hidden = [ch for ch in EVERY if unicodedata.category(ch) in ("Cf", "Cc") and ch != "\x85"
                  and not unicodedata.name(ch, "").startswith(("ARABIC", "SYRIAC", "KAITHI"))]
        self.assertGreater(len(hidden), 60)
        self.assertEqual(named(missed(lambda c: f"cmd /c inv{c}oice", hidden)), [])

    def test_every_other_space_after_a_program(self):
        spaces = [ch for ch in EVERY if unicodedata.category(ch)[0] == "Z"]
        self.assertGreater(len(spaces), 15)
        self.assertEqual(named(missed(lambda c: f"powershell.exe{c}-enc AAAA", spaces)), [])
        self.assertEqual(named(missed(lambda c: f"net{c}user admin /add", spaces)), [])

    def test_styled_alphabets(self):
        styled = [ch for ch in EVERY if unicodedata.name(ch, "").startswith(("MATHEMATICAL", "CIRCLED LATIN"))
                  and unicodedata.normalize("NFKC", ch).isascii() and unicodedata.normalize("NFKC", ch).isalpha()]
        self.assertGreater(len(styled), 700)
        self.assertEqual(named(missed(lambda c: "run " + c * 6, styled)), [])


class DisguiseTests(unittest.TestCase):
    def ids(self, text):
        return {c.id for c, _, _ in check_text(text)}

    def test_system_names_spelled_with_ordinary_keys(self):
        for text in ("C:\\Temp\\svch0st.exe", "C:\\Temp\\1sass.exe", "C:\\Temp\\Isass.exe", "rund1132.exe a.dll,b",
                     "C:\\Temp\\exp1orer.exe", "C:\\Temp\\SVCH0ST.EXE", "C:\\Temp\\srnss.exe",
                     "C:\\Temp\\scvhost.exe", "C:\\Temp\\vvinlogon.exe", "C:\\Temp\\lssas.exe"):
            with self.subTest(text):
                self.assertEqual(self.ids(text), {"imitates-program"})

    def test_real_system_names_are_normal(self):
        for text in ("C:\\Windows\\System32\\svchost.exe -k netsvcs", "C:\\Windows\\System32\\LSASS.EXE", "lsass.exe",
                     "C:\\Windows\\explorer.exe", "EXPLORER.EXE", "rundll32.exe a.dll,b", "WScript.exe a.vbs",
                     "service.exe", "C:\\Windows\\System32\\smss.exe", "modern.exe", "cscript.exe"):
            with self.subTest(text):
                self.assertEqual(self.ids(text), set())

    def test_the_finding_names_the_real_program(self):
        found = {c.id: around for c, around, _ in check_text("run mímikatz now")}
        self.assertIn("looks like mimikatz", found["imitates-program"])

    def test_signs_that_look_normal(self):
        for text in ("start evil\u2024com", "type C:\\a\u2215b", "cmd.exe \u2215c whoami", "GET /\u2025/etc/passwd",
                     "certutil.exe \u2013urlcache", "C:\u00a5Windows"):
            with self.subTest(ascii(text)):
                self.assertIn("disguised-sign", self.ids(text))

    def test_disguised_characters_are_spelled_out(self):
        self.assertEqual(reveal("evil\u2024com"), "evil[U+2024]com")
        self.assertEqual(reveal("\U0001d5c6imi"), "[U+1D5C6]imi")
        self.assertEqual(reveal("caf\u00e9 \u0141\u00f3d\u017a"), "caf\u00e9 \u0141\u00f3d\u017a")
        self.assertEqual(on_screen("a\ufe0fb\u2063c"), "abc")

    def test_long_crafted_lines_stay_fast(self):
        import time
        for part in ("\u2024a", "\u0430\u2009", "powersh\u6f22ll ", "\u0301a", "\U0001d5c6 ", "\u4e00", "a\u4e00"):
            with self.subTest(ascii(part)):
                start = time.process_time()
                check_text(part * 5000)
                self.assertLess(time.process_time() - start, 4)


class RealWritingTests(unittest.TestCase):
    """Normal text in many languages must stay quiet."""
    TEXTS = """Résumé – final.docx|Übergröße Straße|Łódź i Kraków|Smørrebrød på Ærø|İstanbul yazılım şirketi|naïve café
        Đà Nẵng, Việt Nam|Kɨbulugária|Ɔyɔ Ɛkɔ|Ɗan Haɗejiya|Maurícius|baixo sorábio|havajỹnũ|Hawaiʻi|L’équipe d’été
        10 000 €|2:30 PM|Prix : 5 €|20 °C|m² km³|H₂O CO₂|1½ cups|№ 5|3 × 4 = 12|Mme Dupont, 3ᵉ étage
        WindowsとLinux|PDFファイル|Excelを開く|Microsoft® Office™|한국어Word문서|用PowerShell打开|AとB|16∶9
        отчёт за декабрь|Ελληνικά|ελληνικό Word|українська’мова|հայերեն|ქართული|हिन्दी में Word|ไทยWord|עברית Word
        الـPDF|ملف PDF|برنامج powershell الجديد|می\u200cخواهم|TNFα and IFNγ|β-carotene|ΔT|10 µm|5 kΩ|don’t – “stop”
        ❤\ufe0f love|1\ufe0f⃣ first|👨\u200d👩\u200d👧 family|🏳\ufe0f\u200d🌈|C# → F#|a ≤ b|x ≠ y|50‰|Nº 3|1ª vez|São Tomé|Curaçao|Åland|Þórður
        """.replace("\n", "|").split("|")

    def test_normal_writing(self):
        for text in filter(None, map(str.strip, self.TEXTS)):
            for form in (text, unicodedata.normalize("NFD", text), f'WINWORD.EXE "C:\\Users\\huda\\{text}.docx"'):
                with self.subTest(form):
                    self.assertEqual([c.id for c, _, _ in check_text(form)], [])


class QuickLookTests(unittest.TestCase):
    def test_the_quick_look_misses_nothing(self):
        """Ordinary Arabic text skips most of the work. These have only Arabic or Chinese signs, and no letter next
        to one."""
        for text in ("rundll3\u0665.exe", "\u064b-mimikatz", "mimikatz_\u064b", "rundll3\u6f22.exe", "run \u064b_lsass.exe",
                     "\u0627\u0644\u0645\u0644\u0641 rundll3\u0665.exe"):
            with self.subTest(ascii(text)):
                self.assertIn("imitates-program", {c.id for c, _, _ in check_text(text)})


if __name__ == "__main__":
    unittest.main()
