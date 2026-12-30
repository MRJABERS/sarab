"""
Opens build/site in a real browser and checks that Sarab finds the tricks there, and that the page cannot
send anything to another site. Used on GitHub; needs `pip install selenium` and Chrome or Edge.

    python tools/build_site.py && python tools/check_site.py
"""
import functools
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.support.ui import WebDriverWait

SITE = Path(__file__).resolve().parent.parent / "build" / "site"
OUTSIDE = """const done = arguments[0];
fetch("https://example.com/", {mode: "no-cors"}).then(() => done("sent"), () => done("blocked"));"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(SITE)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    kind = (webdriver.EdgeOptions, webdriver.Edge) if sys.platform == "win32" else (
        webdriver.ChromeOptions, webdriver.Chrome)
    options = kind[0]()
    options.add_argument("--headless=new")
    browser = kind[1](options=options)
    try:
        browser.get(f"http://127.0.0.1:{server.server_port}/#example")
        WebDriverWait(browser, 60).until(lambda b: b.find_elements("css selector", "article, #status.error"))
        status = browser.find_element("id", "status").text
        outside = browser.execute_async_script(OUTSIDE)
    finally:
        browser.quit()
        server.shutdown()
    print(f"{status} Sending to another site: {outside}.")
    return 0 if status == "Findings: 21. Records checked: 15." and outside == "blocked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
