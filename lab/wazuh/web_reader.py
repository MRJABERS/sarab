"""
Shows that Wazuh 5.0.0 cannot read an Apache access log line when the user agent contains
a character that Apache writes as \\xhh: any hidden character, accented letter or Arabic
letter, or a tab. The line becomes "unclassified", and no detector reads those, so an
attack in the same line is missed. Run: python web_reader.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from api import Api

LINE = '192.0.2.10 - - [28/Dec/2026:06:00:00 +0000] "GET {path} HTTP/1.1" 200 512 "-" "{agent}"'
ATTACK = "/item?id=1%20UNION%20SELECT%20password%20FROM%20users"
AGENTS = {
    "normal browser": "Mozilla/5.0",
    "hidden joiner (U+200C)": r"Mozilla\xe2\x80\x8c/5.0",
    "accented letter": r"Mozilla/5.0 caf\xc3\xa9",
    "Arabic app name": r"Mozilla/5.0 \xd8\xb3\xd8\xb1\xd8\xa7\xd8\xa8",
    "tab": r"Mozilla/5.0\tx",
}
# A browser sends %C3%A9, but a tool such as curl can send the bytes themselves.
ADDRESSES = {
    "coded letter in address": ATTACK + "&x=%C3%A9",
    "raw letter in address": ATTACK + r"&x=\xc3\xa9",
    "raw U+202E in address": ATTACK + r"&x=\xe2\x80\xae",
}


def check(api, apache_http, agent, path=ATTACK):
    line = LINE.format(path=path, agent=agent)
    status, answer = api("POST", "/_plugins/_content_manager/logtest",
                         {"space": "standard", "queue": 1, "location": "/var/log/apache2/access.log",
                          "event": line, "integration": apache_http})
    message = answer.get("message", {})
    output = message.get("normalization", {}).get("output", {})
    category = output.get("wazuh", {}).get("integration", {}).get("category")
    return category, sorted(m["rule"]["title"] for m in message.get("detection", {}).get("matches", []))


def main():
    api = Api()
    hits = api("GET", "/wazuh-threatintel-integrations/_search?size=300&q=document.metadata.title:apache-http")[1]
    apache_http = next(h["_source"]["document"]["id"] for h in hits["hits"]["hits"]
                       if h["_source"]["document"]["metadata"]["title"] == "apache-http")
    print("The same SQL injection request, with different user agents and addresses:\n")
    lines = {name: (agent, ATTACK) for name, agent in AGENTS.items()}
    lines |= {name: ("Mozilla/5.0", path) for name, path in ADDRESSES.items()}
    for name, (agent, path) in lines.items():
        category, rules = check(api, apache_http, agent, path)
        read = "read as web traffic" if category == "applications" else f"NOT READ ({category})"
        print(f"{name:24} {read:28} rules: {rules or 'none'}")


if __name__ == "__main__":
    main()
