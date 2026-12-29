"""
Sarab as an app: the web page in its own window. Closing the window stops Sarab.
Uses Edge or Chrome, which are on nearly every computer, with an empty profile that is deleted afterwards.
Without them the page opens in the normal browser.
"""
import os
import shutil
import subprocess  # noqa: S404  (starts the browser, from a fixed list of places)
import sys
import tempfile
import threading
import webbrowser
from pathlib import Path

from .web import make_server

WINDOWS = ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe")
OTHERS = ("microsoft-edge", "google-chrome", "chromium", "chromium-browser")


def find_browser():
    """The full path of Edge or Chrome, or None."""
    if sys.platform == "win32":
        for base in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
            for name in WINDOWS:
                path = Path(os.environ.get(base, "")) / name
                if os.environ.get(base) and path.is_file():
                    return str(path)
        return None
    return next((path for name in OTHERS if (path := shutil.which(name))), None)


def command(browser, url, profile):
    return [browser, f"--app={url}", f"--user-data-dir={profile}", "--window-size=1040,900",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync"]


def wait_for_ok(url):
    """No app window: say where Sarab is, and wait until the person is done."""
    text = f"Sarab is open in your browser: {url}\n\nPress OK to stop Sarab."
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, "Sarab", 0x40)
    else:
        input(text.replace("OK", "Enter"))


def run():
    server = make_server()
    url = f"http://127.0.0.1:{server.server_port}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    browser = find_browser()
    try:
        if browser:
            with tempfile.TemporaryDirectory(prefix="sarab-", ignore_cleanup_errors=True) as profile:
                try:
                    subprocess.run(command(browser, url, profile), check=False,  # noqa: S603
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return 0
                except OSError:
                    pass                                # blocked or removed: use the normal browser
        webbrowser.open(url)
        wait_for_ok(url)
    finally:
        server.shutdown()
        server.server_close()
    return 0
