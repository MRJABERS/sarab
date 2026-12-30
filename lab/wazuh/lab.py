"""Sets up, starts and stops a small Wazuh SIEM on this computer. See README.md."""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "5.0.0"
FILES = HERE / "files"                          # Wazuh's own files, passwords and certificates. Never uploaded.
NODE = FILES / "wazuh-docker" / "single-node"
TOOL = f"https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-{VERSION}.sh"
TOOL_SHA256 = "087ad70b9a5e5801c9958e525f1a6b2b44b1f4d8b24ef291c4dc37426612de8a"
CONFIG = """nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      dns:
        - "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
"""


def docker():
    found = shutil.which("docker") or r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    if not Path(found).exists():
        sys.exit("Docker was not found. Install Docker Desktop first.")
    os.environ["PATH"] += os.pathsep + str(Path(found).parent)
    return found


def run(*command, **options):
    return subprocess.run([str(c) for c in command], check=True, **options)


def compose(*args):
    env = {**os.environ, "INDEXER_HEAP_SIZE": "2g"}
    run(docker(), "compose", "-p", "sarab-wazuh", "-f", NODE / "docker-compose.yml", "-f", HERE / "compose.lab.yml",
        *args, env=env)


def setup():
    FILES.mkdir(exist_ok=True)
    for part in ("manager", "dashboard", "indexer"):    # one at a time: all together froze Docker once
        run(docker(), "pull", f"wazuh/wazuh-{part}:{VERSION}")
    if not NODE.exists():
        run("git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1",
            "--branch", f"v{VERSION}", "https://github.com/wazuh/wazuh-docker.git", FILES / "wazuh-docker")
    if not (NODE / "config" / "credentials" / "indexer.env").exists():
        with urllib.request.urlopen(TOOL, timeout=60) as r:
            tool = r.read()
        if hashlib.sha256(tool).hexdigest() != TOOL_SHA256:
            sys.exit("Wazuh's certificate tool has changed since this lab was tested, so it was not run.")
        (NODE / "wazuh-certs-tool.sh").write_bytes(tool)
        (NODE / "config.yml").write_text(CONFIG, encoding="utf-8", newline="\n")
        scripts = "../tools/utils/deployment"       # run inside Linux, because they are Linux scripts
        run(docker(), "run", "--rm", "-u", "0", "--entrypoint", "bash", "-v", f"{FILES / 'wazuh-docker'}:/w",
            "-w", "/w/single-node", f"wazuh/wazuh-indexer:{VERSION}", "-c",
            f"bash {scripts}/certificates-conf.sh --cert --copy --priv && bash {scripts}/credentials-conf.sh",
            stdout=subprocess.DEVNULL)
    print("Ready. Next: python lab.py start")


INDEXER_ENV = NODE / "config" / "credentials" / "indexer.env"


def password():
    for line in INDEXER_ENV.read_text(encoding="utf-8").splitlines():
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1]
    sys.exit("No password found. Run: python lab.py setup")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["setup", "start", "stop", "status", "password", "remove"])
    command = ap.parse_args().command
    if command == "setup":
        return setup()
    if not NODE.exists():
        sys.exit("Run this first: python lab.py setup")
    if command == "start":
        compose("up", "-d", "--wait", "--wait-timeout", "600")
        print("Wazuh is running: https://127.0.0.1:8443  user: admin  password: python lab.py password")
    elif command == "stop":
        compose("stop")
    elif command == "status":
        compose("ps")
    elif command == "password":
        # Not printed: terminals and screen recordings keep what they show.
        print(f"The user is admin. The password is the WAZUH_INDEXER_ADMIN_PASSWORD line in:\n{INDEXER_ENV}")
    elif command == "remove":
        if input("This deletes the lab's data, but not Sarab. Type yes: ") == "yes":
            compose("down", "-v")


if __name__ == "__main__":
    main()
