"""
The local web page. It listens only on this computer (127.0.0.1), keeps files in memory,
never saves them, and never sends anything out.
"""
import io
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from .advice import ADVICE
from .checks import CHECKS
from .readers import ReadError, read
from .scan import scan
from .tricks import TRICKS

MAX_UPLOAD = 100 * 1024 * 1024
PAGE = Path(__file__).with_name("page.html")
HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                                      "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


def result(records):
    report = scan(records, limit=500)
    used = {f.check for f in report.findings}
    return {"problem": report.problem, "records": report.records, "total": report.total, "counts": dict(report.counts),
            "findings": [f.as_dict() for f in report.findings],
            "checks": {c.id: {"title": c.title, "why": c.why, "title_ar": c.title_ar, "why_ar": c.why_ar,
                           "todo": ADVICE[c.id].todo, "todo_ar": ADVICE[c.id].todo_ar,
                           "technique": f"{ADVICE[c.id].technique} {ADVICE[c.id].name}", "url": ADVICE[c.id].url}
                       for c in CHECKS if c.id in used}}


def example():
    for i, t in enumerate(TRICKS, 1):
        yield f"line {i}", {k: v for k, v in t.tricked.items()
                            if k in ("CommandLine", "cs-user-agent", "c-uri")}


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

    def _allowed(self):
        """Only this page may talk to Sarab. Stops other websites open in the same browser."""
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self._send(403, {"error": "Wrong address."})
            return False
        return True

    def do_GET(self):
        if not self._allowed():
            return
        if self.path == "/":
            self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/example":
            self._send(200, result(example()))
        else:
            self._send(404, {"error": "Not found."})

    def do_POST(self):
        self.close_connection = True                    # anything unread is dropped, not mixed into the next request
        if not self._allowed():
            return
        if self.path != "/api/scan" or self.headers.get("X-Sarab") != "1":
            self._send(403, {"error": "Not allowed."})
            return
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            size = -1
        if size < 0:
            self._send(411, {"error": "The file size is missing."})
            return
        if size > MAX_UPLOAD:
            self._send(413, {"error": "The file is over 100 MB. Use the command line for big files: sarab scan FILE"})
            return
        name = unquote(self.headers.get("X-File-Name", "log.txt"))
        try:
            self._send(200, result(read(io.BytesIO(self.rfile.read(size)), name)))
        except ReadError as e:
            self._send(400, {"error": str(e)})
        except OSError:
            pass                                        # the browser went away
        except Exception as e:                          # a bug in Sarab: answer instead of hanging
            self._send(500, {"error": f"Sarab failed on this file, please report it: {type(e).__name__}"})

    def log_message(self, *args):
        pass


def make_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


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
