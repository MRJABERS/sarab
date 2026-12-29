"""Builds docs/checks.md, the reference of every check, from the checks themselves.
Run: python tools/build_docs.py. A test fails if the page is out of date."""
from pathlib import Path

from sarab.advice import ADVICE
from sarab.checks import CHECKS
from sarab.code import CODE_CHECKS

PAGE = Path(__file__).resolve().parent.parent / "docs" / "checks.md"


def _section(c):
    a = ADVICE[c.id]
    return (f"### {c.title}\n\n"
            f"`{c.id}`, **{c.severity}**, [{a.technique} {a.name}]({a.url})\n\n"
            f"{c.why}\n\n"
            f"**What to do:** {a.todo}\n\n"
            f'<div dir="rtl" lang="ar">\n\n**{c.title_ar}**: {c.why_ar}\n\n**ماذا تفعل:** {a.todo_ar}\n\n</div>\n')


def rows(checks):
    return "\n".join(f"| [{c.title}](#{_anchor(c.title)}) | `{c.id}` | {c.severity} | {ADVICE[c.id].technique} |"
                     for c in checks)


def build():
    log = [c for c in CHECKS if c.id in ADVICE and c not in CODE_CHECKS]
    return (
        "# Sarab's checks\n\n"
        "Made from the code by `python tools/build_docs.py`: do not edit by hand.\n\n"
        "Severity: **high** means the text is very likely a trick; **medium** means it is unusual and worth a look; "
        "**low** is often normal.\n\n"
        f"## Log checks ({len(log)})\n\n`sarab scan`, `sarab watch` and the web page run these.\n\n"
        "| Check | Id | Severity | ATT&CK |\n|---|---|---|---|\n" + rows(log) + "\n\n"
        + "\n".join(_section(c) for c in log)
        + f"\n## Source code checks ({len(CODE_CHECKS)})\n\n`sarab code` and the GitHub Action run these.\n\n"
        "| Check | Id | Severity | ATT&CK |\n|---|---|---|---|\n" + rows(CODE_CHECKS) + "\n\n"
        + "\n".join(_section(c) for c in CODE_CHECKS))


def _anchor(title):
    return "".join(ch for ch in title.lower().replace(" ", "-") if ch.isalnum() or ch == "-")


if __name__ == "__main__":
    PAGE.write_text(build(), encoding="utf-8", newline="\n")
    print(f"Wrote {PAGE}")
