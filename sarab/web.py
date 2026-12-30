"""
The local web page. It listens only on this computer (127.0.0.1), reads files as
they arrive, never saves them, and never sends the log anywhere. Only when the person
presses "Check on VirusTotal" does it send one file hash, with their own key.
"""
import io
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from . import virustotal
from .csp import hashes
from .readers import ReadError, read
from .view import example, result

MAX_UPLOAD = 10 * 1024 ** 3     # checked piece by piece, so this is about time, not memory
MAX_EVTX = 1024 ** 3            # the .evtx reader jumps around in the file, so it is kept in memory
TOO_BIG = "The file is too big for this page. Use the command line for big files: sarab scan FILE"
PAGE = Path(__file__).with_name("page.html")
_HTML = PAGE.read_text(encoding="utf-8")
HEADERS = {"Content-Security-Policy": f"default-src 'none'; style-src {hashes(_HTML, 'style')}; "
                                      f"script-src {hashes(_HTML, 'script')}; connect-src 'self'; base-uri 'none'; "
                                      "form-action 'none'; frame-ancestors 'none'; "
                                      "require-trusted-types-for 'script'; trusted-types 'none'",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
           "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}


class Upload(io.BufferedIOBase):
    """The uploaded file, read from the connection as it is needed. Only its first bytes are kept, so it can
    go back to the start while nothing after them has been read. That is all read() needs."""

    def __init__(self, connection, size):
        self.connection, self.size, self.pos, self.head = connection, size, 0, b""
        self.head = self._take(65536)

    def _take(self, size):
        size = min(size, self.size - max(self.pos, len(self.head)))
        data = self.connection.read(size)
        if len(data) < size:
            raise ConnectionError("the browser stopped sending")
        return data

    def readable(self):
        return True

    def read1(self, size=-1):
        size = self.size if size is None or size < 0 else size
        data = self.head[self.pos:self.pos + size] if self.pos < len(self.head) else self._take(size)
        self.pos += len(data)
        return data

    def read(self, size=-1):
        data = self.read1(size)
        return data + self.read1(size) if size is None or size < 0 else data

    def seek(self, offset, whence=0):
        if offset or whence or self.pos > len(self.head):
            raise io.UnsupportedOperation("seek")
        self.pos = 0
        return 0

    def drain(self):
        """Reads the rest: a browser shows an answer only after it has sent the whole file."""
        while self.read1(1024 * 1024):
            pass


class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def _send(self, status, body, kind="application/json; charset=utf-8"):
        body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, status, error, unread=True):
        """An error for a request that was not read. A short one is read first: Windows may drop the answer when a
        connection is closed with something still waiting in it."""
        size = self.headers.get("Content-Length", "")
        try:
            if unread and size.isdecimal() and len(size) < 7:
                self.rfile.read(int(size))
            self._send(status, {"error": error})
        except OSError:
            pass                                        # the browser went away

    def _allowed(self):
        """Only this page may talk to Sarab. Stops other websites open in the same browser."""
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self._refuse(403, "Wrong address.")
            return False
        return True

    def do_GET(self):
        if not self._allowed():
            return
        if self.path == "/":
            self._send(200, _HTML.encode(), "text/html; charset=utf-8")
        elif self.path == "/api/example":
            self._send(200, result(example()))
        elif self.path == "/api/virustotal":            # only whether there is a key, never the key
            self._send(200, {"key": bool(self.server.virustotal_key)})
        else:
            self._send(404, {"error": "Not found."})

    def do_POST(self):
        self.close_connection = True                    # anything unread is dropped, not mixed into the next request
        if not self._allowed():
            return
        if self.path not in ("/api/scan", "/api/virustotal") or self.headers.get("X-Sarab") != "1":
            self._refuse(403, "Not allowed.")
            return
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            size = -1
        if size < 0:
            self._send(411, {"error": "The file size is missing."})
            return
        if self.path == "/api/virustotal":
            self._virustotal(size)
            return
        name = unquote(self.headers.get("X-File-Name", "log.txt"))
        if size > (MAX_EVTX if name.lower().endswith(".evtx") else MAX_UPLOAD):
            self._send(413, {"error": TOO_BIG})
            return
        try:
            upload = Upload(self.rfile, size)
            answer = 200, self._check(upload, name)
        except ReadError as e:
            answer = 400, {"error": str(e)}
        except OSError:
            return                                      # the browser went away
        except Exception as e:                          # a bug in Sarab: answer instead of hanging
            answer = 500, {"error": f"Sarab failed on this file, please report it: {type(e).__name__}"}
        try:
            upload.drain()
            self._send(*answer)
        except OSError:
            pass                                        # the browser went away

    def _virustotal(self, size):
        """Asks about one hash, when the person presses the button. The key stays in memory until Sarab stops."""
        try:
            asked = json.loads(self.rfile.read(size)) if size <= 4096 else None
            value, key = str(asked["hash"]), str(asked.get("key") or self.server.virustotal_key)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            self._refuse(400, "Not a question Sarab understands.", unread=size > 4096)
            return
        try:
            answer = self.server.lookups.ask(value, key)
        except virustotal.BadKey as e:
            self.server.virustotal_key = ""
            self._send(400, {"error": str(e), "code": "key"})
            return
        except virustotal.VirusTotalError as e:
            if isinstance(e, virustotal.LimitReached):
                self.server.virustotal_key = key        # it was accepted
            self._send(502, {"error": str(e), "code": "limit" if isinstance(e, virustotal.LimitReached) else "other"})
            return
        self.server.virustotal_key = key
        self._send(200, answer)

    def _check(self, upload, name):
        if not upload.head.startswith(b"ElfFile\x00") and not name.lower().endswith(".evtx"):
            return result(read(upload, name))
        if upload.size > MAX_EVTX:                      # an .evtx file with another name
            raise ReadError(TOO_BIG)
        return result(read(io.BytesIO(upload.read()), name))

    def log_message(self, *args):
        pass


def make_server(port=0):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.virustotal_key, server.lookups = virustotal.key_from_environment(), virustotal.Lookups()
    return server


def serve(port, open_browser=True):
    server = make_server(port)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Sarab is running at {url}\nPress Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
