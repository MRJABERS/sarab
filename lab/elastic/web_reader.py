"""
Does Elastic read the Apache access log lines that Wazuh 5.0.0 could not? Apache writes any
non-English character in the user agent as \\xhh. This runs Elastic's own Apache pipeline
(Apache integration 3.0.3) on the same SQL injection request with different user agents.
Run: python web_reader.py
"""
import json
import sys
import urllib.request

import yaml

from lab import FILES, call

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
PIPELINE = FILES / "apache-access.yml"


def pipeline():
    if not PIPELINE.exists():
        with urllib.request.urlopen(SOURCE, timeout=60) as r:
            PIPELINE.write_bytes(r.read())
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def main():
    docs = [{"_source": {"@timestamp": "2026-12-28T06:00:00Z", "message": LINE.format(path=ATTACK, agent=agent)}}
            for agent in AGENTS.values()]
    status, answer = call("POST", "/_ingest/pipeline/_simulate", {"pipeline": pipeline(), "docs": docs})
    if status != 200:
        sys.exit(f"Elasticsearch could not run the pipeline: {json.dumps(answer)[:500]}")
    print("The same SQL injection request, with different user agents:\n")
    for name, result in zip(AGENTS, answer["docs"], strict=True):
        source = result.get("doc", {}).get("_source", {})
        error = source.get("error", {}).get("message")
        url = source.get("url", {}).get("original")
        agent = source.get("user_agent", {}).get("original")
        read = f"NOT READ: {error[:60]}" if error else ("read, URL kept" if url == ATTACK else f"read, URL is {url}")
        print(f"{name:24} {read:30} user agent stored as: {agent!r}")


if __name__ == "__main__":
    main()
