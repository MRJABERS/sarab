"""Content-Security-Policy for pages with their own style and script: the browser runs exactly these, by hash, and
nothing that someone managed to add."""
import base64
import hashlib
import re


def hashes(html, tag):
    """The sources for style-src or script-src: one hash for each <style> or <script> in the page."""
    # A browser turns \r\n into \n before it computes the hash.
    html = html.replace("\r\n", "\n").replace("\r", "\n")
    parts = re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S)
    return " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(p.encode()).digest()).decode()}'" for p in parts) \
        or "'none'"
