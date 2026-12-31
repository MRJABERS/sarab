"""What a chat and a SIEM get: no passwords, no working links, a mark where text was cut, and cards for Teams.
tools/check_sinks.py sends from end to end."""
import io
import json
import sys
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from sarab import watch
from sarab.redact import HIDDEN, redact
from sarab.scan import Finding

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import check_sinks  # noqa: E402


def finding(text):
    return Finding("override", "high", "line 1", "Image", text, False)


class RedactTests(unittest.TestCase):
    def test_usual_ways_to_write_a_secret(self):
        key = "Zq9" + "x7" * 12
        for text in (f"app --password={key}", f"app --password {key}", f'app /password:"{key} two"', f"DB_PASSWORD={key}",
                     f'{{"client_secret": "{key}"}}', f"curl -H 'Authorization: Bearer {key}' x", f"x api-key: {key}",
                     f"Authorization: Basic {key}==", f"https://huda:{key}@example.com/x", f"curl -u huda:{key} x",
                     f"net user huda {key} /add", f"net.exe user huda {key}", f"x ghp_{key}", f"x AKIA{'A1' * 8}",
                     f"x eyJ{key}.{key}.{key}", f"?token={key}&x=1", f"-----BEGIN RSA PRIVATE KEY-----{key}",
                     f"app -AccessKey '{key}'"):
            with self.subTest(text):
                hidden = redact(text)
                self.assertIn(HIDDEN, hidden)
                self.assertNotIn(key, hidden)
                self.assertNotIn("A1A1", hidden)

    def test_half_a_secret_where_the_text_was_cut(self):
        """The part that Sarab shows can begin anywhere in the command."""
        for start in range(60):
            command = ("x " * 40 + f"app --password Zq9{'S3' * 10} run " + "y" * 20)[80 + start:]
            whole = f"\u2026{command} nc[U+200C]at z"
            with self.subTest(whole):
                hidden = redact(whole)
                self.assertNotIn("S3", hidden)
                self.assertIn("nc[U+200C]at z", hidden)
        self.assertEqual(redact("\u2026nc[U+200C]at z"), "\u2026nc[U+200C]at z")

    def test_other_text_stays(self):
        for text in ("cmd.exe /c copy a b", "powershell -NoProfile -File x.ps1", "https://example.com:8080/a?b=c",
                     "net user huda /delete", "net user", "the password was changed", "user@example.com",
                     "\u0643\u0644\u0645\u0629 \u0627\u0644\u0633\u0631 \u062c\u062f\u064a\u062f\u0629"):
            self.assertEqual(redact(text), text)

    def test_a_crafted_text_costs_no_time(self):
        for part in ("password", "-u a", "://a", "authorization ", "net user a ", "eyJaaaaaaaaaa.", "-", "a" * 50):
            start = time.process_time()
            redact(part * 100_000)
            self.assertLess(time.process_time() - start, 0.5, part)


class MessageTests(unittest.TestCase):
    def message(self, text, address="http://127.0.0.1:9/x", kind="auto"):
        hook = watch.Webhook(address, private=True, kind=kind)
        hook.deliver = lambda message: ("down", 100, True)
        with redirect_stderr(io.StringIO()):
            hook.send("a.log", finding(text))
        return json.loads(hook.waiting()[0])

    def test_nothing_from_the_log_works_as_a_link_or_a_command(self):
        text = self.message("<!channel> https://evil.example/a --token=abcdef \u202e")["text"]
        for bad in ("<", "://", "abcdef", "\u202e"):
            self.assertNotIn(bad, text)
        self.assertIn("[U+202E]", text)
        self.assertRegex(text, r"\(id SF-[0-9a-f]{16}\)$")

    def test_a_cut_text_says_so(self):
        self.assertIn(" [cut: 700 more characters]", self.message("a " * 500)["text"])
        self.assertNotIn("[cut", self.message("a " * 150)["text"])
        line = watch.cef("a.log", finding("a " * 5000), watch.LONGEST_VALUE)
        self.assertIn("[cut: 6000 more characters] fname=", line)
        self.assertIn("externalId=SF-", line)
        self.assertNotIn("[cut", watch.cef("a.log", finding("a " * 5000)))          # sarab scan --format cef

    def test_teams_gets_a_card(self):
        card = self.message("**a** [b](https://evil.example)", kind="teams")
        self.assertEqual(card["type"], "message")
        body = card["attachments"][0]["content"]["body"]
        self.assertEqual([b["type"] for b in body], ["RichTextBlock"])                  # shows ** and []() as they are
        self.assertIn("**a** [b](https[:]//evil.example)", check_sinks.chat_text(card, True))

    def test_the_address_decides_unless_you_do(self):
        def make(host, kind="auto"):
            return watch.Webhook(f"https://{host}/x", kind=kind).make
        self.assertIs(make("prod-1.westeurope.logic.azure.com"), watch.teams_message)
        self.assertIs(make("a.b.environment.api.powerplatform.com"), watch.teams_message)
        self.assertIs(make("hooks.slack.com"), watch.slack_message)
        self.assertIs(make("logic.azure.com.example.org"), watch.slack_message)
        self.assertIs(make("hooks.slack.com", "teams"), watch.teams_message)
        with self.assertRaisesRegex(ValueError, "format"):
            make("hooks.slack.com", "xml")


class EndToEndTests(unittest.TestCase):
    def test_every_check(self):
        names = list(check_sinks.CHECKS)
        with check_sinks.ThreadPoolExecutor(2) as pool:
            for name, (good, text) in zip(names, pool.map(check_sinks.run, check_sinks.CHECKS.values()), strict=True):
                with self.subTest(name):
                    self.assertIsNot(good, False, text)


if __name__ == "__main__":
    unittest.main()
