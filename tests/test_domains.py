"""Fake web addresses: lookalike letters in domain names, stored as punycode (xn--) or in real letters.
Special letters are written as escapes so this file stays readable everywhere."""
import time
import unittest

from sarab.domains import find
from sarab.normal import NORMAL
from sarab.scan import check_text

APPLE_CYRILLIC = "\u0430\u0440\u0440\u04cf\u0435"           # looks like "apple"


def checks(text):
    return [c.id for c, _, _ in check_text(text)]


class FakeDomainTests(unittest.TestCase):
    def test_punycode_is_decoded(self):
        span = find("dns query xn--80ak6aa92e.com")
        self.assertIsNotNone(span)
        self.assertEqual(span.note, f" (reads as {APPLE_CYRILLIC}.com)")
        self.assertIn("fake-domain", checks("QueryName xn--80ak6aa92e.com"))
        self.assertIn("fake-domain", checks("XN--80AK6AA92E.COM"))

    def test_mixed_letters(self):
        self.assertIsNotNone(find("https://xn--pypal-4ve.com/login"))                # p\u0430ypal
        self.assertIsNotNone(find("https://p\u0430ypal.com/login"))

    def test_real_letters_need_a_web_address_context(self):
        self.assertIsNotNone(find(f"https://{APPLE_CYRILLIC}.com/"))
        self.assertIsNotNone(find(f"{APPLE_CYRILLIC}.com"))                          # the whole field, e.g. DNS
        self.assertIsNone(find(f"go to {APPLE_CYRILLIC}.com now"))
        self.assertIsNone(find("C:\\Temp\\p\u043ewershell.exe"))                    # a file, not an address
        self.assertNotIn("fake-domain", checks("C:\\Temp\\p\u043ewershell.exe"))
        self.assertIn("lookalike-letters", checks("C:\\Temp\\p\u043ewershell.exe"))

    def test_real_international_names_stay_quiet(self):
        for text in ["https://xn--mgbaam7a8h.xn--mgbaam7a8h/",               # Arabic (UAE)
                     "https://xn--e1afmkfd.xn--p1ai/",                       # Russian
                     "https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/",
                     "http://\u03b5\u03c1\u03b5\u03c5\u03bd\u03b1.gr",       # Greek
                     "https://xn--bcher-kva.de/",                             # German, Latin with an accent
                     "https://paypal.com/", "report.v2.pdf", "https://xn--broken-.com"]:
            with self.subTest(text):
                self.assertIsNone(find(text))

    def test_normal_events_stay_quiet(self):
        for event in NORMAL:
            for value in event.values():
                self.assertIsNone(find(value), value)

    def test_long_crafted_lines_stay_fast(self):
        for text in ["a." * 50000, "xn--a." * 20000, "xn--" + "a" * 100000 + ".com", "-." * 50000 + "\u0430"]:
            start = time.process_time()
            check_text(text)
            self.assertLess(time.process_time() - start, 2)


if __name__ == "__main__":
    unittest.main()
