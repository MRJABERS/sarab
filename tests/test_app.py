"""Sarab as an app window, and the page that runs without a server."""
import io
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from sarab import app
from sarab.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_icon  # noqa: E402
import build_site  # noqa: E402


class WindowTests(unittest.TestCase):
    def test_window_shows_the_page_and_closing_it_stops_sarab(self):
        seen = {}

        def browser(command, **_):
            seen["url"] = next(c for c in command if c.startswith("--app="))[6:]
            seen["profile"] = Path(next(c for c in command if c.startswith("--user-data-dir="))[16:])
            self.assertTrue(seen["profile"].is_dir())
            seen["page"] = urllib.request.urlopen(seen["url"], timeout=5).read()
        with mock.patch.object(app, "find_browser", return_value="edge"), \
                mock.patch.object(app.subprocess, "run", side_effect=browser):
            self.assertEqual(main(["web", "--window"]), 0)
        self.assertIn(b"<title>Sarab</title>", seen["page"])
        self.assertFalse(seen["profile"].exists())
        with self.assertRaises(OSError):
            urllib.request.urlopen(seen["url"], timeout=2)

    def test_normal_browser_when_there_is_no_edge_or_it_is_blocked(self):
        for found in (None, "blocked"):
            with mock.patch.object(app, "find_browser", return_value=found), \
                    mock.patch.object(app.subprocess, "run", side_effect=OSError), \
                    mock.patch.object(app.webbrowser, "open") as opened, mock.patch.object(app, "wait_for_ok") as wait:
                self.assertEqual(app.run(), 0)
            opened.assert_called_once()
            wait.assert_called_once()

    def test_only_full_paths_are_started(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(app.sys, "platform", "win32"), \
                mock.patch.dict(app.os.environ, {"ProgramFiles": folder, "ProgramFiles(x86)": "", "LocalAppData": ""}):
            self.assertIsNone(app.find_browser())
            edge = Path(folder, app.WINDOWS[0])
            edge.parent.mkdir(parents=True)
            edge.touch()
            self.assertEqual(app.find_browser(), str(edge))


class SiteTests(unittest.TestCase):
    def test_page_can_only_talk_to_its_own_site(self):
        html = build_site.page()
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', html)[1]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("connect-src 'self';", policy)
        self.assertNotIn("http", policy)
        self.assertNotIn("<!--SITE-->", html)

    def test_needs_only_the_modules_it_packs(self):
        """Runs the browser's code with nothing but the standard library: no compiled packages exist there."""
        script = """
import sys, json
sys.path[:0] = [sys.argv[1], sys.argv[2]]
import browser
ok, r = json.loads(browser.example_json())
def scan(data, name):
    with open("log", "wb") as f:
        f.write(data)
    return json.loads(browser.scan_json("log", name))
ok2, r2 = scan("run m\\u00edmikatz".encode(), "pasted.txt")
ok3, r3 = scan(b"ElfFile\\0", "a.evtx")
print(ok, r["records"], ok2, r2["findings"][0]["check"], ok3, "app" in r3["error"])
"""
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder, "sarab")
            package.mkdir()
            for name in [f"{m}.py" for m in build_site.MODULES] + ["lookalikes.json"]:
                (package / name).write_bytes((ROOT / "sarab" / name).read_bytes())
            done = subprocess.run([sys.executable, "-I", "-S", "-c", script, folder, str(ROOT / "site")],
                                  capture_output=True, text=True, timeout=60, cwd=folder)
        self.assertEqual(done.stdout.split(), ["True", "15", "True", "imitates-program", "False", "True"], done.stderr)

    def test_changed_download_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(build_site, "CACHE", Path(folder)), \
                mock.patch.object(build_site.urllib.request, "urlopen", return_value=io.BytesIO(b"something else")), \
                self.assertRaises(SystemExit):
            build_site.pyodide()


class IconTests(unittest.TestCase):
    def test_icon_is_up_to_date(self):
        icon = (ROOT / "tools/app/sarab.ico").read_bytes()
        self.assertEqual(icon[:6], b"\0\0\1\0" + bytes([len(build_icon.SIZES), 0]))
        self.assertEqual(icon.count(b"\x89PNG"), len(build_icon.SIZES))


if __name__ == "__main__":
    unittest.main()
