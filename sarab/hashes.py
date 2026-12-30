"""
Finds the file hashes in a log record, and which file each one belongs to.

A record can name several files but hash only one: when cmd.exe starts "svch0st.exe", Sysmon gives the hash
of cmd.exe. Showing that as the hash of svch0st.exe would clear a bad file, so the owner is always named.
Only labelled hashes count. Logs are full of other text that looks like one: temporary files, keys, ids.
"""
import json
import re

from .display import reveal

LENGTH = {"sha256": 64, "sha1": 40, "md5": 32}
_PAIR = re.compile(r"\b(SHA256|SHA1|MD5)=([0-9A-Fa-f]+)\b", re.I)
_NAMED = re.compile(r"^(.*?)[._]?(sha-?256|sha-?1|md5)$", re.I)
_NOT_FILES = re.compile(r"tls|ssl|cert|x509|thumbprint|signature|ja3|password|key", re.I)
_TEXT_LINE = re.compile(r"^[ \t]*(\w+): (.*)$", re.M)      # not \s*$ at the end: slow on a long line of spaces
# Where the owner's name is, for each kind of hash field. The first one present wins.
_SYSMON = ("ImageLoaded", "TargetFilename", "Image")
_BESIDE = ("executable", "path", "FolderPath", "_path", "FileName", "name")
MOST = 4                                                # files shown for one finding


def _good(kind, value):
    return len(value) == LENGTH[kind] and re.fullmatch(r"[0-9A-Fa-f]+", value) and set(value) != {"0"}


def _owner(fields, stem, names):
    lower = {k.lower(): v for k, v in fields.items()}
    for name in names:
        value = lower.get((stem + name).lower())
        if value:
            return value
    return ""


def _nested(fields):
    """Windows events are also stored as one text ("Image: ...") or as JSON inside JSON."""
    yield fields
    for value in fields.values():
        if len(value) > 100_000 or "ash" not in value:
            continue
        if "\n" in value:
            yield {k: v.strip() for k, v in _TEXT_LINE.findall(value)}
        elif value[:1] == "{":
            try:
                inside = json.loads(value)
            except (ValueError, RecursionError):
                continue
            yield {k: v for k, v in inside.items() if isinstance(v, str)}


def _all(fields):
    """(owner, {kind: hash}) for every labelled hash."""
    for name, value in fields.items():
        stem, _, last = name.rpartition(".")
        stem += "." if stem else ""
        pairs = {k.lower(): v.lower() for k, v in _PAIR.findall(value) if _good(k.lower(), v)}
        if pairs and last.lower() in ("hashes", "hash", "line"):
            # Sysmon event 24 hashes what was copied to the clipboard, which is not a file.
            if _owner(fields, stem, ("ClientInfo",)):
                continue
            yield _owner(fields, stem, _SYSMON) if last.lower() != "line" else "", pairs
            continue
        m = _NAMED.match(name)
        kind = m and m[2].lower().replace("-", "")
        if not m or not _good(kind, value) or _NOT_FILES.search(m[1]):
            continue
        stem = m[1]
        if stem.lower().endswith(("hash", "hashes")):   # Elastic: process.hash.sha256, process.executable
            stem = stem[:stem.lower().rindex("hash")]
        yield _owner(fields, stem, _BESIDE + _SYSMON), {kind: value.lower()}


def _name(path):
    return re.split(r"[\\/]", path.strip().strip('"'))[-1]


def files(fields, text, disguised):
    """The hashed files of a record: [{"file", "flagged", "sha256", "sha1", "md5"}], with only the hashes that
    exist. text: the value a finding is about. flagged: this is the file with the disguised name in it, which
    is checked with disguised(name)."""
    found = []
    for part in _nested(fields):
        for owner, hashes in _all(part):
            for f in found:                             # the same file again, or the same hash without a name
                if f["file"] == owner if f["file"] and owner else hashes.items() & f.items():
                    f.update(hashes, file=f["file"] or owner)
                    break
            else:
                found.append({"file": owner, **hashes})
    out = [{"file": f["file"],
            "flagged": any(n and n in text and bool(disguised(n)) for n in (_name(f["file"]), f["file"])),
            **{k: f[k] for k in LENGTH if k in f}} for f in found]
    return sorted(out, key=lambda f: not f["flagged"])[:MOST]


def best(file):
    """(kind, hash): the strongest hash the log has for this file."""
    return next((k, file[k]) for k in LENGTH if k in file)


def shown(found):
    """The same files, ready to show: names from the log are revealed, and the best hash gets a link to the
    page VirusTotal has about it. Making the link sends nothing."""
    return [{**f, "file": reveal(f["file"]), "kind": best(f)[0], "hash": best(f)[1],
             "link": "https://www.virustotal.com/gui/file/" + best(f)[1]} for f in found]


def whose(file):
    """Which file a hash belongs to, for people. file: one of shown()."""
    if not file["file"]:
        return "the log does not say of which file"
    return file["file"] if file["flagged"] else f"of {file['file']}, not of the disguised name"
