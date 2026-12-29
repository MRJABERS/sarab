"""
Reads log files a record at a time: Windows .evtx, JSON, JSON lines, CSV, and plain text.
Every reader gives (where, {field: text}).

Attackers can write into logs, so one strange line must never stop the rest from being checked: what
cannot be read as JSON or CSV is read as plain text, and damaged .evtx records are counted and skipped.
"""
import csv
import io
import json
from itertools import chain

MAX_WHOLE_JSON = 100 * 1024 * 1024
MAX_DEPTH = 40
# The first bytes of common files that are not logs: zip, gzip, 7z, programs, images, PDF, SQLite, journald.
NOT_LOGS = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf", b"\x7fELF", b"MZ\x90", b"\x89PNG", b"\xff\xd8\xff", b"%PDF",
            b"SQLite format 3", b"LPKSHHRH")
_CONTROL = bytes(b for b in range(32) if b not in b"\t\r\n\x1b")


class ReadError(Exception):
    """The file can't be read. The message is written for the person using Sarab."""


class Pairs(list):
    """A JSON object as (name, value) pairs. A dict would keep only the last of two fields with the same
    name, so the first one could hide something."""


def _object(pairs):
    return Pairs(pairs)


def flatten(value, name="", depth=0):
    """Nested data -> (dotted name, text) pairs. Names are kept too: they can carry tricks as well."""
    if depth > MAX_DEPTH:
        try:
            yield name or "text", json.dumps(value, ensure_ascii=False)     # very deep: check the rest as one text
        except RecursionError as e:
            raise ValueError("nested too deeply") from e
    elif isinstance(value, (dict, Pairs)):
        for k, v in value.items() if isinstance(value, dict) else value:
            yield from flatten(v, f"{name}.{k}" if name else str(k), depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from flatten(v, f"{name}[{i}]", depth + 1)
    elif isinstance(value, str):
        yield name or "text", value


def fields(pairs):
    """{name: text}, keeping every value: a repeated name gets a number."""
    out = {}
    for name, value in pairs:
        key, n = name, 2
        while key in out:
            key, n = f"{name} ({n})", n + 1
        out[key] = value
    return out


def _evtx(stream):
    try:
        from evtx import PyEvtxParser
    except ImportError as e:
        raise ReadError("Reading .evtx files needs one more package. Run: pip install evtx") from e
    try:
        records = iter(PyEvtxParser(stream).records_json())
    except (RuntimeError, OSError, ValueError) as e:
        raise ReadError(f"This is not a readable .evtx file ({e}).") from e
    damaged, first = 0, ""
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except (RuntimeError, OSError, ValueError) as e:
            damaged, first = damaged + 1, first or str(e).split("\n", 1)[0][:200]
            if damaged > 1_000_000:                     # a reader that never ends would hang here
                break
            continue
        where = f"record {record['event_record_id']}"
        try:
            yield where, fields(flatten(_parse(record["data"])))
        except (ValueError, RecursionError):
            yield where, {"record": record["data"]}
    if damaged:
        raise ReadError(f"{damaged} damaged records in this .evtx file could not be read ({first}).")


def _encoding(head):
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if len(head) >= 16:                                 # UTF-16 without its usual mark: every other byte is zero
        even, odd = head[::2].count(0) * 2 / len(head), head[1::2].count(0) * 2 / len(head)
        if odd > 0.4 and even < 0.05:
            return "utf-16-le"
        if even > 0.4 and odd < 0.05:
            return "utf-16-be"
    return "utf-8-sig"


def _parse(text):
    return json.loads(text, object_pairs_hook=_object)


def _json_values(text):
    decoder, pos = json.JSONDecoder(object_pairs_hook=_object), 0
    while True:
        while pos < len(text) and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= len(text):
            return
        value, pos = decoder.raw_decode(text, pos)
        yield from value if isinstance(value, list) and not isinstance(value, Pairs) else [value]


def _is_json(line):
    try:
        return isinstance(json.loads(line), dict)
    except (ValueError, RecursionError):
        return False


def _lines(lines):
    """JSON lines or plain text. A line that is not JSON after all is checked as text."""
    for i, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        if not line:
            continue
        if line[0] in "{[":
            try:
                values = [fields(flatten(v)) for v in _json_values(line)]
            except (ValueError, RecursionError):
                pass
            else:
                for value in values:
                    yield f"line {i}", value
                continue
        yield f"line {i}", {"line": line}


def _whole_json(text):
    """A JSON file written over many lines. If it is broken or very big, its lines are checked as text."""
    body = text.read(MAX_WHOLE_JSON + 1)
    if len(body) <= MAX_WHOLE_JSON:
        try:
            values = [fields(flatten(v)) for v in _json_values(body)]
        except (ValueError, RecursionError):
            pass
        else:
            for i, value in enumerate(values, 1):
                yield f"event {i}", value
            return
    yield from _lines(chain(io.StringIO(body + text.readline(), newline="\n"), text))


def _csv(text):
    csv.field_size_limit(10 * 1024 * 1024)
    last = [""]

    def remember():
        for line in text:
            last[0] = line
            yield line
    rows, names, i = csv.reader(remember()), None, 0
    while True:
        i += 1
        try:
            row = next(rows)
        except StopIteration:
            return
        except csv.Error:                               # not a proper row: check the line as text
            yield f"row {i}", {"line": last[0].rstrip("\r\n")}
            continue
        if not row:
            i -= 1
        elif names is None:
            names = row
        else:                                           # values past the last heading are checked too
            yield f"row {i}", fields((names[n] if n < len(names) else f"column {n + 1}", v)
                                     for n, v in enumerate(row))


def read(stream, name, encoding=None):
    """stream: an open binary file that can seek. name: used only for its ending."""
    head = stream.read(65536)
    stream.seek(0)
    if head.startswith(b"ElfFile\x00") or name.lower().endswith(".evtx"):
        yield from _evtx(stream)
        return
    encoding = encoding or _encoding(head)
    # A few zero bytes are normal in web logs (anyone can send them), so they must not stop the scan.
    control = len(head) - len(head.translate(None, _CONTROL))
    if not encoding.lower().replace("_", "-").startswith(("utf-16", "utf-32")) \
            and (head.startswith(NOT_LOGS) or control > len(head) * 0.3):
        raise ReadError("This looks like a binary file, not a log.")
    try:
        text = io.TextIOWrapper(stream, encoding=encoding, errors="replace", newline="\n")
        first = head.decode(encoding, "replace").lstrip("\ufeff \t\r\n")
    except LookupError as e:
        raise ReadError(f"Unknown text encoding: {encoding}") from e
    first_line = first.split("\n", 1)[0]
    try:
        if name.lower().endswith(".csv"):
            yield from _csv(text)
        elif first[:1] in ("{", "[") and first_line.strip() in ("{", "[", "[{") and not _is_json(first_line):
            yield from _whole_json(text)
        else:
            yield from _lines(text)
    except (ValueError, RecursionError) as e:
        raise ReadError(f"The file could not be read to the end: {e}") from e
    finally:
        text.detach()
