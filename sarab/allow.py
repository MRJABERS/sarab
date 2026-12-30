"""
Allow files: findings a team has checked and decided are safe, such as an Arabic program name
that really has a number and a right-to-left mark before its ending. Sarab still counts them, but does not report them.

    [[allow]]
    check = "direction-in-program"            # a check id, or a list of them
    text = "تثبيت الطابعة 2"                   # the stored text contains this (or its [U+...] form)
    field = "Image"                           # optional, * and ? work
    file = "*.jsonl"                          # optional, * and ? work
    reason = "Our Arabic printer installer, checked on 29 Dec 2026"

Every entry needs a reason, so the next person knows why it is allowed.
"""
import json
import tomllib
from dataclasses import dataclass
from datetime import date
from fnmatch import fnmatchcase
from glob import escape

from . import code  # noqa: F401  (adds the source code checks to BY_ID)
from .checks import BY_ID
from .display import reveal

KEYS = {"check", "text", "field", "file", "where", "reason"}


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


def load(path):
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
        if not str(entry.get("reason", "")).strip():
            raise AllowError(f"{where}: add a reason, so the next person knows why this is allowed")
        checks = entry.get("check", [])
        checks = (checks,) if isinstance(checks, str) else tuple(checks) if isinstance(checks, list) else (checks,)
        for c in checks:
            if checks and (not isinstance(c, str) or c not in BY_ID):
                raise AllowError(f"{where}: there is no check called {c!r}")
        if not (checks or entry.get("text") or entry.get("field") or entry.get("file") or entry.get("where")):
            raise AllowError(f"{where}: say what to allow (check, text, field, file or where)")
        rules.append(Rule(checks, *(str(entry.get(k, "")) for k in ("text", "field", "file", "where", "reason"))))
    if set(data) - {"allow"}:
        other = ", ".join(sorted(set(data) - {"allow"}))
        raise AllowError(f"{path}: only [[allow]] entries are understood, not {other}")
    return rules


def reason(rules, finding, file):
    """The reason a finding is allowed, or None."""
    for rule in rules:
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
                      f"reason = {json.dumps(f'Already there on {today}: check it, then say why it is safe')}", ""]
    return "\n".join(lines)
