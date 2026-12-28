"""
Sends Sarab's events through the lab's Wazuh, with Wazuh's own rules only, and reports
what it catches: the plain attack, then the same attack with Sarab's trick.
Run: python compare.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from api import Api
from raw import raw
from sarab.normal import NORMAL
from sarab.tricks import TRICKS


def rule_sets(api):
    """{integration: the kinds of events its detector reads}, for every enabled integration with rules."""
    query = {"query": {"bool": {"must": [{"term": {"space.name": "standard"}}, {"term": {"document.enabled": True}}]}}}
    hits = api("POST", "/wazuh-threatintel-integrations/_search?size=300", query)[1]["hits"]["hits"]
    return {h["_source"]["document"]["id"]: (h["_source"]["document"].get("detector") or {}).get("source", [])
            for h in hits if h["_source"]["document"].get("rules")}


def normalize(api, event):
    """Wazuh's own reading of the raw line. A line it cannot read is "unclassified", and no detector reads those."""
    location, line = raw(event)
    status, answer = api("POST", "/_plugins/_content_manager/logtest/normalization",
                         {"space": "standard", "queue": 1, "location": location, "event": line})
    output = answer.get("message", answer).get("output", {})
    category = output.get("wazuh", {}).get("integration", {}).get("category")
    return output, category not in (None, "unclassified")


def caught(api, sets, event, space="standard"):
    """(Wazuh could read the line, titles of the rules that fired)"""
    output, readable = normalize(api, event)
    category = output.get("wazuh", {}).get("integration", {}).get("category")
    titles = set()
    for integration, sources in sets.items():
        if f"wazuh-events-v5-{category}" not in sources:  # as in real Wazuh: a detector reads only its own kinds
            continue
        for wait in (0, 10, 20, 40, 60):               # Wazuh answers 429 when its memory is full; it frees it soon
            time.sleep(wait)
            status, answer = api("POST", "/_plugins/_content_manager/logtest/detection",
                                 {"space": space, "integration": integration, "input": output})
            if status != 429:
                break
        if status != 200:
            raise RuntimeError(f"detection failed: {answer}")
        titles.update(m["rule"]["title"] for m in answer.get("message", answer).get("matches", []))
    return readable, sorted(titles)


def main():
    api = Api()
    sets = rule_sets(api)
    print(f"Checking against {len(sets)} Wazuh rule sets. This takes about 15 minutes.\n", flush=True)
    if "--normal-only" not in sys.argv:
        tricks(api, sets)
    false_alarms(api, sets)


def tricks(api, sets):
    hidden = []
    for trick in TRICKS:
        _, plain = caught(api, sets, trick.plain)
        readable, after = caught(api, sets, trick.tricked)
        lost = sorted(set(plain) - set(after))
        if lost:
            hidden.append(trick.id)
        print(f"{'HIDDEN' if lost else 'same  '} {trick.id:18} plain {len(plain)}, tricked {len(after)}"
              + ("" if readable else "  (Wazuh could not read the tricked line)"))
        for title in lost:
            print(f"         lost: {title}")
    print(f"\nThe trick hid an alert in {len(hidden)} of {len(TRICKS)} cases: {', '.join(hidden) or 'none'}",
          flush=True)


def false_alarms(api, sets):
    alarms = [(e, t) for e in NORMAL for t in [caught(api, sets, e)[1]] if t]
    print(f"Wazuh's own rules fired on {len(alarms)} of {len(NORMAL)} normal events.")
    for e, titles in alarms:
        print("   ", ascii(e.get("Image") or e.get("c-uri") or e.get("cs-uri-query"))[-50:], titles)


if __name__ == "__main__":
    main()
