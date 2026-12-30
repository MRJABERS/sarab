"""
Which lines a change adds, so `sarab code` can look at a pull request and not at the whole project.

    sarab code --since origin/main .     asks git
    sarab code --diff change.patch       reads a patch, or - for standard input

A patch comes from the person whose code is being checked, so nothing in it is trusted. Lines are counted from
the numbers in each @@ header, because an added line can itself look like a header. Git is told to treat every
file as text and to ignore the project's own diff settings: a .gitattributes file could otherwise hide a file.
"""
import re
import subprocess
from pathlib import Path

_HUNK = re.compile(r"@@ -\d{1,9}(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@")
_QUOTED = re.compile(r'\\([0-7]{3}|[abfnrtv"\\])')
_SIGNS = dict(zip("abfnrtv\"\\", "\a\b\f\n\r\t\v\"\\", strict=True))


class ChangeError(Exception):
    """A change that cannot be read. The message is for the user."""


def _name(text):
    """The file name of a +++ line. Git puts a name with odd characters in quotes, with codes in it."""
    text = text.rstrip("\r")
    if text.startswith('"'):
        end = text.rfind('"')
        data = _QUOTED.sub(lambda m: chr(int(m[1], 8)) if m[1].isdigit() else _SIGNS[m[1]],
                           text[1:end].encode("utf-8").decode("latin-1"))
        text = data.encode("latin-1", "replace").decode("utf-8", "replace")
    else:
        text = text.split("\t")[0]                      # other tools write a date after a tab
    return text


def _new_name(line):
    """The name in a "diff --git a/NAME b/NAME" line, or None if the two names are not the same."""
    rest = line[len("diff --git "):].rstrip("\r")
    middle = len(rest) // 2
    first, second = rest[:middle], rest[middle + 1:]
    if len(rest) % 2 == 0 or rest[middle] != " ":
        return None
    first, second = _name(first), _name(second)
    return second[2:] if first[:2] == "a/" and second[:2] == "b/" and first[2:] == second[2:] else None


def parse(patch):
    """{file: (is it a new file, [(line number, added line)])} from a unified diff."""
    files, name, new, old_left, new_left, number = {}, None, False, 0, 0, 0
    source, header, bare = "", None, set()
    for line in patch.split("\n"):
        if old_left > 0 or new_left > 0:                # inside a hunk: only its first character counts
            sign = line[:1]
            if sign == "+":
                files[name][1].append((number, line[1:]))
            if sign in ("+", " ", "", "\r"):
                number += 1
                new_left -= 1
            if sign in ("-", " ", "", "\r"):
                old_left -= 1
            continue
        if line.startswith("diff --git "):
            header = _new_name(line)
        elif line.startswith("new file mode ") and header:          # an empty or binary file has no +++ line
            bare.add(header)
        elif line.startswith(("rename to ", "copy to ")):           # neither has a renamed file with no other change
            files.setdefault(_name(line.split(" to ", 1)[1]), (True, []))
        elif line.startswith("--- "):
            source = _name(line[4:])
        elif line.startswith("+++ "):
            target = _name(line[4:])
            new = source == "/dev/null"
            name = None if target == "/dev/null" else target
            if name and name.startswith("b/") and (new or source.startswith("a/")):
                name = name[2:]
            bare.discard(header)
            if name:
                files.setdefault(name, (new, []))
        elif line.startswith("@@"):
            m = _HUNK.match(line)
            if not m:
                raise ChangeError("this patch has a header that cannot be read: " + ascii(line[:80]))
            if name is None and int(m[3] or 1) > 0:
                raise ChangeError("this patch adds lines before it names a file")
            old_left, number, new_left = int(m[1] or 1), int(m[2]), int(m[3] or 1)
    if old_left > 0 or new_left > 0:
        raise ChangeError("this patch ends in the middle of a change")
    for name in sorted(bare):
        files.setdefault(name, (True, []))
    return files


def _git(folder, *args):
    try:
        done = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, check=False)  # noqa: S603, S607
    except OSError as e:
        raise ChangeError(f"git could not be started: {e}") from e
    if done.returncode:
        said = done.stderr.decode("utf-8", "replace").strip().split("\n")[0]
        raise ChangeError(ascii(said)[1:-1] or "git stopped with an error")
    return done.stdout


def since(ref, paths):
    """{file: line numbers added since the branch left ref, or None for a new file}, for files under paths.
    Changes that are not committed yet count too."""
    if ref.startswith("-") or not ref.strip():
        raise ChangeError(f"not a name of a branch, tag or commit: {ascii(ref)}")
    top = Path(_git(".", "rev-parse", "--show-toplevel").decode("utf-8", "replace").rstrip("\r\n"))
    try:
        commit = _git(top, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}").decode().strip()
        base = _git(top, "merge-base", commit, "HEAD").decode().strip()
    except ChangeError as e:
        raise ChangeError(f"git does not know {ascii(ref)}, or it has no history in common with this branch. In "
                          "GitHub Actions, give actions/checkout the setting fetch-depth: 0") from e
    patch = _git(top, "-c", "core.quotePath=true", "-c", "diff.suppressBlankEmpty=false", "diff", "--no-color",
                 "--no-ext-diff", "--no-textconv", "--no-renames", "--text", "--unified=0", "--ignore-submodules",
                 "--src-prefix=a/", "--dst-prefix=b/", base, "--")
    changed = {top / name: None if new else {n for n, _ in added}
               for name, (new, added) in parse(patch.decode("utf-8", "replace")).items()}
    others = _git(top, "ls-files", "--others", "--exclude-standard", "-z").decode("utf-8", "replace")
    changed |= {top / name: None for name in others.split("\0") if name}
    roots = [Path(p).resolve() for p in paths]
    out = {}
    for path, lines in sorted(changed.items()):
        whole = path.resolve()
        if path.is_file() and any(whole == r or r in whole.parents for r in roots):
            here = Path.cwd().resolve()
            out[whole.relative_to(here) if here in whole.parents else whole] = lines
    return out
