"""Sarab without a server: called from site.js, inside the browser."""
import io
import json

from sarab.readers import ReadError, read
from sarab.view import example, result

APP = "Windows .evtx files cannot be read in the browser yet. Use the Windows app instead."


def scan_json(data, name):
    data = data.to_bytes() if hasattr(data, "to_bytes") else bytes(data)
    if data[:7] == b"ElfFile":
        return json.dumps([False, {"error": APP}])
    try:
        return json.dumps([True, result(read(io.BytesIO(data), name))])
    except ReadError as e:
        return json.dumps([False, {"error": str(e)}])


def example_json():
    return json.dumps([True, result(example())])
