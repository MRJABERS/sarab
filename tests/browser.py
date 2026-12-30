"""Drives the Chrome or Edge that is already on this computer, without a window and without another package. The browser
speaks its DevTools protocol over a WebSocket, and this is the small part of both that the tests need."""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

PLACES = (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
          r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
          "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge")
KEYS = {"Tab": 9, "Enter": 13, "Escape": 27, " ": 32}


def find():
    return next((p for p in PLACES if os.path.exists(p)), None) or next(filter(None, map(shutil.which, NAMES)), None)


class Browser:
    def __init__(self):
        self.folder = tempfile.mkdtemp(prefix="sarab-browser-")
        options = ["--headless=new", "--remote-debugging-port=0", f"--user-data-dir={self.folder}", "--no-first-run",
                   "--disable-gpu", "--disable-background-networking", "--disable-component-update", "--disable-sync",
                   "--lang=en-US", *(["--no-sandbox"] if os.environ.get("CI") else [])]
        self.process = subprocess.Popen([find(), *options, "about:blank"], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
        port_file, end = Path(self.folder, "DevToolsActivePort"), time.monotonic() + 60
        while not (port_file.exists() and port_file.read_text().count("\n")):
            if time.monotonic() > end or self.process.poll() is not None:
                self.close()
                raise RuntimeError("the browser did not start")
            time.sleep(0.05)
        port, path = port_file.read_text().split("\n")[:2]
        self.sock = socket.create_connection(("127.0.0.1", int(port)), timeout=60)
        self.data, self.number, self.events, self.session = b"", 0, [], None
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n"
                           "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.data:
            self.data += self.sock.recv(4096)
        head, self.data = self.data.split(b"\r\n\r\n", 1)
        assert b" 101 " in head.split(b"\r\n")[0] + b" ", head

    def _take(self, size):
        while len(self.data) < size:
            more = self.sock.recv(1 << 20)
            if not more:
                raise ConnectionError("the browser closed the connection")
            self.data += more
        part, self.data = self.data[:size], self.data[size:]
        return part

    def _message(self):
        text, last = b"", False
        while not last:
            first, size = self._take(2)
            size &= 127
            if size > 125:
                size = struct.unpack(">H" if size == 126 else ">Q", self._take(2 if size == 126 else 8))[0]
            body, last = self._take(size), first & 128
            if first & 15 < 8:                          # not a ping or a goodbye
                text += body
            else:
                last = False
        return json.loads(text)

    def ask(self, method, **params):
        self.number += 1
        data = json.dumps({"id": self.number, "method": method, "params": params,
                           **({"sessionId": self.session} if self.session else {})}).encode()
        size = (bytes([128 | len(data)]) if len(data) < 126 else b"\xfe" + struct.pack(">H", len(data))
                if len(data) < 65536 else b"\xff" + struct.pack(">Q", len(data)))
        mask = os.urandom(4)
        self.sock.sendall(b"\x81" + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        while True:
            answer = self._message()
            if answer.get("id") == self.number:
                if "error" in answer:
                    raise RuntimeError(f"{method}: {answer['error']}")
                return answer["result"]
            self.events.append(answer)

    def open(self, url, width=1280, height=900, dark=False):
        """A new empty page, so nothing is left from the test before."""
        self.session = None
        context = self.ask("Target.createBrowserContext")["browserContextId"]
        target = self.ask("Target.createTarget", url="about:blank", browserContextId=context)["targetId"]
        self.session = self.ask("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        for part in ("Page", "Runtime", "Log", "Network"):
            self.ask(part + ".enable")
        self.ask("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
        self.ask("Emulation.setEmulatedMedia", features=[
            {"name": "prefers-color-scheme", "value": "dark" if dark else "light"},
            {"name": "prefers-reduced-motion", "value": "reduce"}])
        self.events.clear()
        self.ask("Page.navigate", url=url)
        self.wait("document.readyState === 'complete' && location.href !== 'about:blank'")

    def run(self, script):
        answer = self.ask("Runtime.evaluate", expression=script, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in answer:
            raise RuntimeError(answer["exceptionDetails"].get("exception", {}).get("description", script))
        return answer["result"].get("value")

    def wait(self, script):
        end = time.monotonic() + 30
        while not self.run(script):
            if time.monotonic() > end:
                raise TimeoutError(script)
            time.sleep(0.02)

    def key(self, name, shift=False):
        text = {"Enter": "\r", " ": " "}.get(name)
        for kind in ("keyDown", "keyUp"):
            self.ask("Input.dispatchKeyEvent", type=kind, key=name, code="Space" if name == " " else name,
                     windowsVirtualKeyCode=KEYS[name], modifiers=8 if shift else 0,
                     **({"text": text} if text and kind == "keyDown" else {}))

    def choose_file(self, selector, path):
        node = self.ask("Runtime.evaluate", expression=f"document.querySelector({json.dumps(selector)})")["result"]
        self.ask("DOM.setFileInputFiles", files=[str(path)], objectId=node["objectId"])

    def pdf(self):
        return base64.b64decode(self.ask("Page.printToPDF", preferCSSPageSize=True, printBackground=True)["data"])

    def problems(self):
        """Errors of the page, blocked content included, and every address it asked for."""
        self.run("1")                                   # so that events which are on their way arrive
        wrong = [e["params"] for e in self.events if e["method"] == "Runtime.exceptionThrown"
                 or e["method"] == "Log.entryAdded" and e["params"]["entry"]["level"] == "error"]
        asked = [e["params"]["request"]["url"] for e in self.events if e["method"] == "Network.requestWillBeSent"]
        return wrong, asked

    def close(self):
        self.process.kill()
        self.process.wait()
        if hasattr(self, "sock"):
            self.sock.close()
        for _ in range(20):                             # Windows keeps files of a stopped program for a moment
            shutil.rmtree(self.folder, ignore_errors=True)
            if not os.path.exists(self.folder):
                break
            time.sleep(0.1)
