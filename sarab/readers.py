"""
Reads log files a record at a time: Windows .evtx, JSON, JSON lines, CSV, and plain text.
Every reader gives (where, {field: text}).

Attackers can write into logs, so one strange line must never stop the rest from being checked: what
cannot be read as JSON or CSV is read as plain text, and damaged .evtx records are counted and skipped.
"""
import csv
import io
import json

MAX_WHOLE_JSON = 100 * 1024 * 1024
MAX_DEPTH = 40
MAX_LINE = 16 * 1024 * 1024     # characters. A longer line is checked in pieces, so memory use has a limit
PIECE, OVERLAP = 1024 * 1024, 1000      # pieces share some text, so a trick at the cut is still seen
MAX_FIELDS = 1_000_000          # in one record. More are checked as one text instead
MAX_COLUMNS = 10_000            # in one CSV row
MAX_NAME = 300                  # characters. The name of a list is repeated for everything in it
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


def _short(name):
    """The start and the end of a long name."""
    return f"{name[:40]}…{name[-40:]}"


def flatten(value):
    """Nested data -> [(dotted name, text)]. Names are kept too: they can carry tricks as well. A very long name is
    checked once, as a value, and only its short form is repeated: with one name of 20 KB and a list under it, a line
    of 45 KB would otherwise take 20 seconds."""
    out = []
    _flatten(value, "", 0, out)
    return out


def _flatten(value, name, depth, out):
    if len(name) > MAX_NAME:
        out.append((_short(name), name))
        name = _short(name)
    if type(value) is str:                              # by far the most common, so it comes first
        out.append((name or "text", value))
    elif depth > MAX_DEPTH:
        try:
            out.append((name or "text", json.dumps(value, ensure_ascii=False)))     # very deep: the rest as one text
        except RecursionError as e:
            raise ValueError("nested too deeply") from e
    elif isinstance(value, (dict, Pairs)):
        for k, v in value.items() if isinstance(value, dict) else value:
            _flatten(v, f"{name}.{k}" if name else str(k), depth + 1, out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _flatten(v, f"{name}[{i}]", depth + 1, out)


def fields(pairs):
    """{name: text}, keeping every value: a repeated name gets a number."""
    out, last = {}, {}                                  # last: the last number each repeated name got
    for name, value in pairs:
        key = name
        while key in out:
            last[name] = last.get(name, 1) + 1
            key = f"{name} ({last[name]})"
        out[key] = value
        if len(out) > MAX_FIELDS:
            raise ValueError("too many fields")
    return out


def _missing(stream):
    """True if an .evtx file is shorter than its first bytes promise: the end was lost or taken away. A cut between two
    blocks of records leaves no damaged record behind, so nothing else would show it."""
    head = stream.read(44)
    size = stream.seek(0, 2)
    stream.seek(0)
    return len(head) == 44 and head[:8] == b"ElfFile\x00" and (
        size < int.from_bytes(head[40:42], "little") + int.from_bytes(head[42:44], "little") * 65536)


def _evtx(stream):
    cut = "" if not _missing(stream) else " The file is cut off: records at its end are missing."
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
        raise ReadError(f"{damaged} damaged records in this .evtx file could not be read ({first}).{cut}")
    if cut:
        raise ReadError(cut.strip())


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


def _long(first, text):
    """The rest of a very long line, in pieces that overlap."""
    line, tail = first, ""
    while line:
        for start in range(0, len(line), PIECE):
            yield tail + line[start:start + PIECE]
            tail = line[start + PIECE - OVERLAP:start + PIECE] if start + PIECE < len(line) else line[-OVERLAP:]
        if line.endswith("\n"):
            return
        line = text.readline(MAX_LINE)


def _bounded(text):
    """(number, line or piece, is it a whole line?)"""
    number = 0
    while line := text.readline(MAX_LINE):
        number += 1
        if len(line) < MAX_LINE or line.endswith("\n"):
            yield number, line, True
        else:
            for piece in _long(line, text):
                yield number, piece, False


def _lines(text):
    """JSON lines or plain text. A line that is not JSON after all is checked as text."""
    for i, line, whole in _bounded(text):
        line = line.rstrip("\r\n")
        if not line:
            continue
        if not whole:
            yield f"line {i}", {"line": line}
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
    yield from _lines(_Joined(body, text))


class _Joined:
    """Text that was already read, followed by the rest of the file."""

    def __init__(self, start, rest):
        self.start, self.rest = io.StringIO(start, newline="\n"), rest

    def readline(self, size):
        line = self.start.readline(size)
        if line.endswith("\n") or len(line) == size:
            return line
        return line + self.rest.readline(size - len(line))


def _csv(text):
    csv.field_size_limit(10 * 1024 * 1024)
    pending = []                                        # the lines read since the last good row

    def remember():
        for _, line, _ in _bounded(text):
            pending.append(line)
            yield line
    rows, names, i = csv.reader(remember()), None, 0
    while True:
        i += 1
        try:
            row = next(rows)
        except StopIteration:
            return
        except csv.Error:                               # not a proper row: check its lines as text. An open quote
            for line in pending:                        # can swallow many lines, so all of them are checked
                yield f"row {i}", {"line": line.rstrip("\r\n")}
            pending.clear()
            continue
        lines, pending[:] = pending[:], []
        if len(row) > MAX_COLUMNS:
            for line in lines:
                yield f"row {i}", {"line": line.rstrip("\r\n")}
            continue
        if not row:
            i -= 1
        elif names is None:
            names = [_short(n) if len(n) > MAX_NAME else n for n in row]
            if names != row:                            # the long ones are checked once, here
                yield "row 1", fields((_short(n), n) for n in row if len(n) > MAX_NAME)
        else:                                           # values past the last heading are checked too
            yield f"row {i}", fields((names[n] if n < len(names) else f"column {n + 1}", v)
                                     for n, v in enumerate(row))


def read_line(line, encoding=None):
    """The records in one line (bytes) of a growing log. Nothing here can be refused as "not a log": a line
    that starts like a PDF would otherwise be a way to hide."""
    try:
        text = line.decode(encoding or _encoding(line), "replace")
    except LookupError as e:
        raise ReadError(f"Unknown text encoding: {encoding}") from e
    yield from _lines(io.StringIO(text, newline="\n"))


def _is_binary(head, encoding):
    """Not a log? The first bytes of a PDF or a program are not enough: anyone can write them into a log."""
    if encoding.lower().replace("_", "-").startswith(("utf-16", "utf-32")):
        return False
    # A few zero bytes are normal in web logs (anyone can send them), so they must not stop the scan.
    control = len(head) - len(head.translate(None, _CONTROL))
    return control > len(head) * 0.3 or head.startswith(NOT_LOGS) and (
        control > len(head) * 0.02 or head.decode("utf-8", "replace").count("\ufffd") > len(head) * 0.02)


def read(stream, name, encoding=None):
    """stream: an open binary file that can seek. name: used only for its ending."""
    head = stream.read(65536)
    stream.seek(0)
    if head.startswith(b"ElfFile\x00") or name.lower().endswith(".evtx"):
        yield from _evtx(stream)
        return
    encoding = encoding or _encoding(head)
    if _is_binary(head, encoding):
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
