"""Sets up, starts and stops a small Elasticsearch and Kibana on this computer. See README.md."""
import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "9.6.0"
FILES = HERE / "files"                          # passwords and downloads. Never uploaded.
SETTINGS = FILES / "lab.env"
URL = "http://127.0.0.1:9201"
KIBANA = "http://127.0.0.1:5601"
IMAGES = ("elasticsearch", "kibana")


def docker():
    found = shutil.which("docker") or r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    if not Path(found).exists():
        sys.exit("Docker was not found. Install Docker Desktop first.")
    os.environ["PATH"] += os.pathsep + str(Path(found).parent)
    return found


def settings():
    if not SETTINGS.exists():
        sys.exit("Run this first: python lab.py setup")
    return dict(line.split("=", 1) for line in SETTINGS.read_text(encoding="utf-8").splitlines() if "=" in line)


def compose(*args, kibana=False):
    env = {**os.environ, **settings(), "VERSION": VERSION}
    profile = ["--profile", "kibana"] if kibana else []
    subprocess.run([docker(), "compose", "-f", str(HERE / "compose.yml"), *profile, *args], check=True, env=env)


def call(method, path, body=None, user="elastic", base=URL, kind=None):
    """One request to the lab's Elasticsearch (or Kibana, with base=KIBANA). Returns (status, answer)."""
    password = settings()["ELASTIC_PASSWORD"]
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    kind = kind or ("application/x-ndjson" if isinstance(body, bytes) else "application/json")
    request = urllib.request.Request(base + path, data, method=method, headers={
        "Content-Type": kind, "kbn-xsrf": "sarab-lab",
        "Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()})
    try:
        with urllib.request.urlopen(request, timeout=120) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {"error": text}


def setup(without_kibana=False):
    FILES.mkdir(exist_ok=True)
    for image in IMAGES[:1] if without_kibana else IMAGES:      # one at a time: all together froze Docker once
        subprocess.run([docker(), "pull", f"docker.elastic.co/{image}/{image}:{VERSION}"], check=True)
    if not SETTINGS.exists():
        values = {"ELASTIC_PASSWORD": secrets.token_urlsafe(18), "KIBANA_PASSWORD": secrets.token_urlsafe(18)}
        values |= {f"KIBANA_KEY_{n}": secrets.token_hex(32) for n in (1, 2, 3)}
        SETTINGS.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    print("Ready. Next: python lab.py start")


def add_data_view():
    """Lets Kibana's Discover page show the events that compare.py loads. No time field, so every
    event shows whatever time range is picked."""
    view = {"id": "sarab-events", "title": "sarab-events", "name": "Sarab events"}
    status, answer = call("POST", "/api/data_views/data_view", {"data_view": view, "override": True}, base=KIBANA)
    if status != 200:
        print(f"Kibana is running, but the Sarab events view could not be added: {answer}")


def start(kibana):
    compose("up", "-d", "--wait", "--wait-timeout", "600", "elasticsearch")
    if kibana:
        status, answer = call("POST", "/_security/user/kibana_system/_password",
                              {"password": settings()["KIBANA_PASSWORD"]})
        if status != 200:
            sys.exit(f"Could not set Kibana's password: {answer}")
        compose("up", "-d", "--wait", "--wait-timeout", "600", "kibana", kibana=True)
        add_data_view()
        print("Kibana is running: http://127.0.0.1:5601  user: elastic  password: python lab.py password")
    else:
        print("Elasticsearch is running on http://127.0.0.1:9201. Add --kibana to also start the web interface.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["setup", "start", "stop", "status", "password", "remove"])
    ap.add_argument("--kibana", action="store_true", help="with start: also start Kibana, the web interface")
    ap.add_argument("--without-kibana", action="store_true", help="with setup: download only Elasticsearch")
    a = ap.parse_args()
    if a.command == "setup":
        return setup(a.without_kibana)
    if a.command == "start":
        start(a.kibana)
    elif a.command == "stop":
        compose("stop", kibana=True)
    elif a.command == "status":
        compose("ps", kibana=True)
    elif a.command == "password":
        settings()                                      # stops with advice if the lab is not set up
        print(f"The user is elastic. The password is the ELASTIC_PASSWORD line in:\n{SETTINGS}")
    elif a.command == "remove":
        if input("This deletes the lab's data, but not Sarab. Type yes: ") == "yes":
            compose("down", "-v", kibana=True)


if __name__ == "__main__":
    main()
