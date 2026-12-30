"""
Allow files: findings a team has checked and decided are safe, such as an Arabic program name
that really has a number and a right-to-left mark before its ending. Sarab still counts them, but does not report them.

    [[allow]]
    check = "direction-in-program"            # a check id, or a list of them
    text = "تثبيت الطابعة 2"                   # the stored text contains this (or its [U+...] form)
    field = "Image"                           # optional, * and ? work
    file = "*.jsonl"                          # optional, * and ? work
    reason = "Our Arabic printer installer, checked on 29 Dec 2026"
    owner = "IT desktop team"                 # optional
    expires = 2027-06-30                      # optional: after this day Sarab reports the finding again

Every entry needs a reason, so the next person knows why it is allowed. An entry that would silence much more than one
finding, such as a whole check or every .jsonl file, is refused unless it also says broad = true.
"""
import json
import re
import tomllib
from dataclasses import dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from glob import escape

from . import code  # noqa: F401  (adds the source code checks to BY_ID)
from .checks import BY_ID
from .display import reveal

KEYS = {"check", "text", "field", "file", "where", "reason", "owner", "expires", "broad"}
SOON = 14                                               # days: warn before an entry ends
UNCHECKED = "Already there on"                          # starts the reason that --baseline writes


class AllowError(Exception):
    """The allow file is wrong. The message says where."""


@dataclass(frozen=True)
class Rule:
    checks: tuple
    text: str
    field: str
    file: str
    where: str
    reason: str
    owner: str = ""
    expires: date | None = None
    source: str = ""                                    # which entry of which file, for messages

    def matches(self, finding, file):
        if self.checks and finding.check not in self.checks:
            return False
        if self.field and not fnmatchcase(finding.field, self.field) \
                and not fnmatchcase(reveal(finding.field), self.field):
            return False
        if self.file and not fnmatchcase(file.replace("\\", "/"), self.file) \
                and not fnmatchcase(file.replace("\\", "/").rsplit("/", 1)[-1], self.file):
            return False
        if self.where and finding.where != self.where:
            return False
        return not self.text or self.text in finding.text or self.text in reveal(finding.text)


def _precise(pattern):
    """True if a pattern with * and ? still names something: "*Printer*" does, "*", "?" and "*.jsonl" do not."""
    literal = re.sub(r"\[(.)\]", r"\1", pattern)         # [*] is a real star
    literal = re.sub(r"\[[^\]]*\]", "*", literal)
    literal = re.sub(r"^[*?./\\]*[*?]\.\w+$", "", literal)
    return len(re.sub(r"[*?\s./\\]", "", literal)) >= 3


def _is_broad(entry, checks):
    """A few characters of the text, or a check together with a place, are enough to be precise."""
    if len(reveal(entry.get("text", "")).strip()) >= 3:
        return False
    return not (checks and (entry.get("where") or any(_precise(entry.get(k, "")) for k in ("field", "file"))))


def _expires(entry, where):
    value = entry.get("expires")
    if value is None or type(value) is date:
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    if isinstance(value, datetime):
        return value.date()
    raise AllowError(f"{where}: expires must be a date, like 2027-06-30")


def names(paths):
    """Allow files as text for a message: one name, or several."""
    return ", ".join(paths) if isinstance(paths, list | tuple) else str(paths)


def load(path):
    """The entries of an allow file, or of a list of them."""
    if isinstance(path, list | tuple):
        return [rule for one in path for rule in load(one)]
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise AllowError(f"Could not open the allow file {path}: {e}") from e
    except ValueError as e:                             # not TOML, or not UTF-8
        raise AllowError(f"The allow file {path} is not valid TOML: {e}") from e
    rules = []
    entries = data.get("allow", [])
    if not isinstance(entries, list):
        raise AllowError(f"{path}: write each entry under its own [[allow]] line")
    for n, entry in enumerate(entries, 1):
        where = f"{path}, entry {n}"
        if not isinstance(entry, dict):
            raise AllowError(f"{where}: each entry must be an [[allow]] table")
        unknown = set(entry) - KEYS
        if unknown:
            raise AllowError(f"{where}: unknown key {', '.join(sorted(unknown))}. Use: {', '.join(sorted(KEYS))}")
        for key in KEYS - {"check", "expires", "broad"}:
            if not isinstance(entry.get(key, ""), str):
                raise AllowError(f"{where}: {key} must be text in quotes")
        if not isinstance(entry.get("broad", False), bool):
            raise AllowError(f"{where}: broad must be true or false")
        if not entry.get("reason", "").strip():
            raise AllowError(f"{where}: add a reason, so the next person knows why this is allowed")
        checks = entry.get("check", [])
        checks = (checks,) if isinstance(checks, str) else tuple(checks) if isinstance(checks, list) else (checks,)
        for c in checks:
            if checks and (not isinstance(c, str) or c not in BY_ID):
                raise AllowError(f"{where}: there is no check called {c!r}")
        if not (checks or entry.get("text") or entry.get("field") or entry.get("file") or entry.get("where")):
            raise AllowError(f"{where}: say what to allow (check, text, field, file or where)")
        if _is_broad(entry, checks) and not entry.get("broad"):
            raise AllowError(f"{where}: this would silence much more than one finding. Add the text of the finding, or "
                             "a check with a field or file, or write broad = true if you really mean it")
        rules.append(Rule(checks, *(entry.get(k, "") for k in ("text", "field", "file", "where", "reason", "owner")),
                          _expires(entry, where), where))
    if set(data) - {"allow"}:
        other = ", ".join(sorted(set(data) - {"allow"}))
        raise AllowError(f"{path}: only [[allow]] entries are understood, not {other}")
    return rules


def warnings(rules, today=None):
    """What the team should know: entries that ended, or end soon."""
    today = today or date.today()
    out = []
    for rule in rules:
        if rule.expires is None or (rule.expires - today).days > SOON:
            continue
        ask = f" Ask {rule.owner}." if rule.owner else ""
        ended = "ended on" if rule.expires < today else "ends after"
        effect = ", so its findings are reported again" if rule.expires < today else ""
        out.append(reveal(f"{rule.source} ({rule.reason}) {ended} {rule.expires}{effect}.{ask}"))
    return out


def ended(rules, today=None):
    """Entries whose last day has passed."""
    return [r for r in rules if r.expires is not None and r.expires < (today or date.today())]


def reason(rules, finding, file, today=None):
    """The reason a finding is allowed, or None."""
    for rule in rules:
        if rule.expires is not None and rule.expires < (today or date.today()):
            continue
        if rule.matches(finding, file):
            return rule.reason
    return None


def baseline(results):
    """An allow file with one entry per finding, to start from what a team already has."""
    lines = ["# Made by sarab scan --baseline. Check each entry and write in the reason why it is safe.", ""]
    seen = set()
    today = date.today().isoformat()
    for _file, report in results:
        for f in report.findings:
            key = (f.check, f.field, reveal(f.text))
            if key in seen:
                continue
            seen.add(key)
            lines += ["[[allow]]", f"check = {json.dumps(f.check)}",
                      # a [0] in a name must not be read as a pattern
                      f"field = {json.dumps(escape(reveal(f.field)), ensure_ascii=False)}",
                      f"text = {json.dumps(reveal(f.text), ensure_ascii=False)}",
                      f"reason = {json.dumps(f'{UNCHECKED} {today}: check it, then say why it is safe')}", ""]
    return "\n".join(lines)
