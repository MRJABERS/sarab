"""
Reads log files a record at a time: Windows .evtx, JSON, JSON lines, CSV, and plain text.
Every reader gives (where, {field: text}).
"""
import csv
import io
import json

MAX_WHOLE_JSON = 100 * 1024 * 1024
MAX_DEPTH = 40


class ReadError(Exception):
    """The file can't be read. The message is written for the person using Sarab."""


def flatten(value, name="", depth=0):
    """Nested data -> (dotted name, text) pairs. Names are kept too: they can carry tricks as well."""
    if depth > MAX_DEPTH:
        raise ReadError("The data is nested too deeply.")
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten(v, f"{name}.{k}" if name else str(k), depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from flatten(v, f"{name}[{i}]", depth + 1)
    elif isinstance(value, str):
        yield name or "text", value


def _evtx(stream):
    try:
        from evtx import PyEvtxParser
    except ImportError as e:
        raise ReadError("Reading .evtx files needs one more package. Run: pip install evtx") from e
    try:
        for record in PyEvtxParser(stream).records_json():
            yield f"record {record['event_record_id']}", dict(flatten(json.loads(record["data"])))
    except (RuntimeError, OSError, ValueError) as e:
        raise ReadError(f"This is not a readable .evtx file ({e}).") from e


def _encoding(head):
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    return "utf-8-sig"


def _json_values(text):
    decoder, pos = json.JSONDecoder(), 0
    while True:
        while pos < len(text) and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= len(text):
            return
        value, pos = decoder.raw_decode(text, pos)
        yield from value if isinstance(value, list) else [value]


def _is_json(line):
    try:
        return isinstance(json.loads(line), dict)
    except (ValueError, RecursionError):
        return False


def read(stream, name, encoding=None):
    """stream: an open binary file that can seek. name: used only for its ending."""
    head = stream.read(65536)
    stream.seek(0)
    if head.startswith(b"ElfFile\x00") or name.lower().endswith(".evtx"):
        yield from _evtx(stream)
        return
    encoding = encoding or _encoding(head)
    if b"\x00" in head and encoding != "utf-16":
        raise ReadError("This looks like a binary file, not a log.")
    try:
        text = io.TextIOWrapper(stream, encoding=encoding, errors="replace", newline="\n")
    except LookupError as e:
        raise ReadError(f"Unknown text encoding: {encoding}") from e
    first = head.decode(encoding, "replace").lstrip()
    first_line = first.split("\n", 1)[0]
    try:
        if name.lower().endswith(".csv"):
            csv.field_size_limit(10 * 1024 * 1024)
            for i, row in enumerate(csv.DictReader(text), 2):
                yield f"row {i}", {str(k): v for k, v in row.items() if isinstance(v, str)}
        elif first[:1] in ("{", "[") and not _is_json(first_line) and first_line.strip() in ("{", "[", "[{"):
            body = text.read(MAX_WHOLE_JSON + 1)
            if len(body) > MAX_WHOLE_JSON:
                raise ReadError("This JSON file is too big to read in one go. Save it as one event per line.")
            for i, value in enumerate(_json_values(body), 1):
                yield f"event {i}", dict(flatten(value))
        else:
            for i, line in enumerate(text, 1):
                line = line.rstrip("\r\n")
                if not line:
                    continue
                if line[0] in "{[":
                    try:
                        for value in _json_values(line):
                            yield f"line {i}", dict(flatten(value))
                        continue
                    except (ValueError, RecursionError):
                        pass                            # not JSON after all: check it as plain text
                yield f"line {i}", {"line": line}
    except (csv.Error, ValueError, RecursionError) as e:
        raise ReadError(f"The file could not be read as {name.rsplit('.', 1)[-1]}: {e}") from e
    finally:
        text.detach()
