"""Sarab without a server: called from site.js, inside the browser."""
import json

from sarab.readers import ReadError, read
from sarab.view import example, result

APP = "Windows .evtx files cannot be read in the browser yet. Use the Windows app instead."


def scan_json(path, name):
    """path: the person's file, which the browser reads from disk piece by piece."""
    try:
        with open(path, "rb") as f:
            if f.read(7) == b"ElfFile":
                return json.dumps([False, {"error": APP}])
            f.seek(0)
            return json.dumps([True, result(read(f, name))])
    except ReadError as e:
        return json.dumps([False, {"error": str(e)}])


def example_json():
    return json.dumps([True, result(example())])
