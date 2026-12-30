"""
Does Elastic read the Apache access log lines that Wazuh 5.0.0 could not? Apache writes any
non-English character in the user agent as \\xhh. This runs Elastic's own Apache pipeline
(Apache integration 3.0.3) on the same SQL injection request with different user agents.

Then it stores one line for each hidden and direction character, in the browser name and in the web address, the way
Elastic's pipeline leaves them, and runs both ready-made packs on them. Run: python web_reader.py
"""
import json
import sys
import urllib.parse
import urllib.request

import yaml

from events import INDEX, load_events
from lab import FILES, call
from packs import fired
from sarab import packs
from sarab.display import DIRECTION

# The same lines as ../wazuh/web_reader.py, so the two results can be compared.
LINE = '192.0.2.10 - - [28/Dec/2026:06:00:00 +0000] "GET {path} HTTP/1.1" 200 512 "-" "{agent}"'
ATTACK = "/item?id=1%20UNION%20SELECT%20password%20FROM%20users"
AGENTS = {
    "normal browser": "Mozilla/5.0",
    "hidden joiner (U+200C)": r"Mozilla\xe2\x80\x8c/5.0",
    "accented letter": r"Mozilla/5.0 caf\xc3\xa9",
    "Arabic app name": r"Mozilla/5.0 \xd8\xb3\xd8\xb1\xd8\xa7\xd8\xa8",
    "tab": r"Mozilla/5.0\tx",
}

COMMIT = "a646cc562253ddbb26d1e6e32028b2c993ffe4ed"         # elastic/integrations, 29 Dec 2026
SOURCE = (f"https://raw.githubusercontent.com/elastic/integrations/{COMMIT}/packages/apache/data_stream/"
          "access/elasticsearch/ingest_pipeline/default.yml")
# The same attack with one unusual character in the address, which Apache writes the same way. A browser sends %C3%A9
# instead, but a tool such as curl can send the bytes themselves.
ADDRESSES = {
    "coded letter in address": ATTACK + "&x=%C3%A9",
    "raw letter in address": ATTACK + r"&x=\xc3\xa9",
    "raw U+202E in address": ATTACK + r"&x=\xe2\x80\xae",
}
COMMON = "\u00ad\u200b\u200c\u200d\u2060\ufeff"                    # the hidden characters that attackers use most
PIPELINE = FILES / "apache-access.yml"


def pipeline():
    if not PIPELINE.exists():
        with urllib.request.urlopen(SOURCE, timeout=60) as r:
            PIPELINE.write_bytes(r.read())
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def coded(text):
    """Text as Apache writes it to its log."""
    return "".join(c if " " <= c <= "~" else "".join(f"\\x{b:02x}" for b in c.encode()) for c in text)


def hidden_lines():
    """{id: line}: every hidden and direction character in each place an attacker can put it, and harmless lines."""
    lines = {"ok:plain": LINE.format(path="/", agent="Mozilla/5.0"),
             "ok:accent": LINE.format(path="/", agent=coded("Mozilla/5.0 caf\u00e9")),
             "ok:arabic": LINE.format(path="/", agent=coded("Mozilla/5.0 \u0633\u0631\u0627\u0628"))}
    for c in COMMON + DIRECTION:
        name = f"U+{ord(c):04X}"
        lines[f"agent:{name}"] = LINE.format(path="/", agent=coded(f"sql{c}map/1.7"))
        lines[f"percent:{name}"] = LINE.format(path=f"/get?f=a{urllib.parse.quote(c)}fdp.exe", agent="Mozilla/5.0")
        lines[f"raw:{name}"] = LINE.format(path=f"/get?f=a{coded(c)}fdp.exe", agent="Mozilla/5.0")
    return lines


def run_packs(pipe):
    lines = hidden_lines()
    status, answer = call("PUT", "/_ingest/pipeline/sarab-apache", pipe)
    if status != 200:
        sys.exit(f"Elasticsearch refused the pipeline: {json.dumps(answer)[:500]}")
    load_events()                                       # makes a new index; its own events do not count here
    body = "".join(json.dumps({"index": {"_index": INDEX, "_id": key}}) + "\n"
                   + json.dumps({"@timestamp": "2026-12-28T06:00:00Z", "message": line}) + "\n"
                   for key, line in lines.items())
    status, answer = call("POST", "/_bulk?refresh=true&pipeline=sarab-apache", body.encode())
    if status != 200 or answer.get("errors"):
        sys.exit(f"Could not load the lines: {json.dumps(answer)[:500]}")
    places = {"agent": "in the browser name", "percent": "in the address as %E2%80%AE",
              "raw": "in the address as \\xe2\\x80\\xae", "ok": "harmless lines"}
    print(f"\n{'What the packs find':36}" + "".join(f"{t:>16}" for t in ("elastic-eql", "elastic-lucene")))
    found = {}
    for target in ("elastic-eql", "elastic-lucene"):
        found[target] = set()
        for rule in packs.load(target)["rules"]:
            ids, error = fired(target, rule["query"])
            if error:
                sys.exit(f"{target} {rule['file']}: {error}")
            found[target] |= ids
    for place, text in places.items():
        ids = [k for k in lines if k.startswith(place + ":")]
        counts = [f"{sum(k in found[t] for k in ids)} of {len(ids)}" for t in found]
        print(f"{text:36}" + "".join(f"{c:>16}" for c in counts))
        only = sorted(k.split(":")[1] for k in ids if k in found["elastic-eql"])
        if place != "ok" and len(only) < len(ids):
            missed = [k.split(":")[1] for k in ids if k not in found["elastic-eql"]]
            print(f"    missed: {' '.join(missed)}")
    load_events()                                       # leave the small set for Kibana


def main():
    lines = {name: (ATTACK, agent) for name, agent in AGENTS.items()}
    lines |= {name: (path, "Mozilla/5.0") for name, path in ADDRESSES.items()}
    docs = [{"_source": {"@timestamp": "2026-12-28T06:00:00Z", "message": LINE.format(path=path, agent=agent)}}
            for path, agent in lines.values()]
    status, answer = call("POST", "/_ingest/pipeline/_simulate", {"pipeline": pipeline(), "docs": docs})
    if status != 200:
        sys.exit(f"Elasticsearch could not run the pipeline: {json.dumps(answer)[:500]}")
    print("The same SQL injection request, with different user agents and addresses:\n")
    for (name, (path, _)), result in zip(lines.items(), answer["docs"], strict=True):
        source = result.get("doc", {}).get("_source", {})
        error = source.get("error", {}).get("message")
        url = source.get("url", {}).get("original")
        agent = source.get("user_agent", {}).get("original")
        read = f"NOT READ: {error[:60]}" if error else ("read, URL kept" if url == path else "read, URL LOST"
                                                        if url is None else f"read, URL is {url}")
        print(f"{name:24} {read:30} user agent stored as: {agent!r}")
    run_packs(pipeline())


if __name__ == "__main__":
    main()
