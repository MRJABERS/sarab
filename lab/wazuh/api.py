"""Talks to the lab's Wazuh indexer. Only 127.0.0.1, checked with the lab's own certificate."""
import base64
import json
import ssl
import urllib.error
import urllib.request

from lab import NODE, password

URL = "https://127.0.0.1:9200"


class Api:
    def __init__(self):
        self.context = ssl.create_default_context(cafile=str(NODE / "config" / "root-ca" / "certs" / "root-ca.pem"))
        self.context.check_hostname = False         # the certificate says "wazuh.indexer", we connect to 127.0.0.1
        self.auth = "Basic " + base64.b64encode(f"admin:{password()}".encode()).decode()

    def __call__(self, method, path, body=None):
        request = urllib.request.Request(URL + path, None if body is None else json.dumps(body).encode(), method=method,
                                         headers={"Content-Type": "application/json", "Authorization": self.auth})
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=60) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(text)
            except ValueError:
                return e.code, {"error": text}
