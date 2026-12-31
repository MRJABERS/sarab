"""
Hides passwords and keys in text that goes to a chat. Many people read a chat, and a command line may hold a password.
The SIEM still gets the whole text, because the log it came from is there already.

This knows the usual ways to write a secret. It cannot know all of them, so a chat is still no place for secret logs.
"""
import re

HIDDEN = "[hidden]"
LONGEST = 4000                          # more than a chat message ever shows, so a long text costs no time
_NAME = r"[\w-]{0,40}(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
_VALUE = r"(?:\"[^\"]*\"?|'[^']*'?|[^\s\"'&,;]+)"
_RULES = [(re.compile(pattern, re.I), put) for pattern, put in (
    (r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*", HIDDEN),
    (r"\b(authorization[\"']?\s{0,3}[:=]\s{0,3}[\"']?(?:basic|bearer|negotiate|ntlm|digest|token)\s{1,3})[^\"']+",
     rf"\1{HIDDEN}"),
    (r"\b(bearer\s{1,3})[\w.~+/=-]{8,}", rf"\1{HIDDEN}"),
    (r"(://[^\s/:@]{0,100}:)[^\s/@]{1,300}@", rf"\1{HIDDEN}@"),
    (rf"({_NAME}[\"']?\s{{0,3}}[:=]\s{{0,3}}){_VALUE}", rf"\1{HIDDEN}"),
    (rf"((?:--?|/){_NAME}\s{{1,3}}){_VALUE}", rf"\1{HIDDEN}"),
    (r"((?:^|\s)(?:-u|--user|--proxy-user)[ =]?[\"']?[^\s:\"']{1,100}:)[^\s\"']+", rf"\1{HIDDEN}"),
    (r"(\bnet1?(?:\.exe)?\"?\s{1,3}user\s{1,3}[^\s/]{1,100}\s{1,3})[^\s/]\S*", rf"\1{HIDDEN}"),
    (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_\w{20,}|\bgithub_pat_\w{20,}|\bxox[a-z]-[\w-]{10,}"
     r"|\beyJ[\w-]{10,}\.[\w-]{5,}(?:\.[\w-]*)?", HIDDEN))]


# A finding shows only the text around the trick. Where it was cut, "--password=" may be gone and the password not. So
# the first two words after a cut go too, unless they are what the finding is about.
_CUT = re.compile(r"^\u2026(?:(?!\[U\+)[ -~])*?(?:\s(?:(?!\[U\+)[!-~])+|\s*$)(?=\s|$)")


def redact(text):
    """The text, with everything that looks like a password or key replaced."""

    if len(text) > LONGEST:
        text = text[:LONGEST] + " [and more]"
    for pattern, put in _RULES:
        text = pattern.sub(put, text)
    return _CUT.sub("\u2026" + HIDDEN, text)
