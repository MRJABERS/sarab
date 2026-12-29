"""
Loads Sarab's 12 rules into the lab's Wazuh, translated to Wazuh's field names, and
reports whether Wazuh then catches each trick. Run: python load_rules.py

Wazuh renames log fields when it reads them (CommandLine becomes process.command_line),
so the same rule needs Wazuh's names. The detection patterns are Sarab's own, unchanged.
"""
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from api import Api
from raw import raw
from sarab.normal import NORMAL
from sarab.tricks import TRICKS
from wazuh_patterns import PATTERNS

HERE = Path(__file__).resolve().parent
RULES = HERE.parent.parent / "sarab" / "rules"
OUT = HERE / "rules-wazuh"
INTEGRATION = "sarab"               # one integration holds every rule


def translate(path):
    """Sarab's rule, written in the pattern language Wazuh understands."""
    rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    field, pattern = PATTERNS[path.name]
    return {"metadata": {"title": rule["title"], "author": "MRJABERS", "description": rule.get("description", "")},
            "status": "experimental", "level": rule["level"], "logsource": {"product": INTEGRATION},
            "enabled": True, "detection": {"condition": "selection", "selection": {f"{field}|re": pattern}}}


def load(api):
    OUT.mkdir(exist_ok=True)
    added = []
    for old in draft_rules(api):                        # replace what an earlier run loaded
        api("DELETE", f"/_plugins/_content_manager/rules/{old}")
    for path in sorted(RULES.glob("*.yml")):
        rule = translate(path)
        (OUT / path.name).write_text(yaml.safe_dump(rule, allow_unicode=True, sort_keys=False), encoding="utf-8")
        status, answer = api("POST", "/_plugins/_content_manager/rules",
                             {"integration": INTEGRATION_ID, "resource": rule})
        if status not in (200, 201):
            sys.exit(f"{path.name}: {answer}")
        added.append(answer["message"])
    return added


def ensure_integration(api):
    hits = api("GET", f"/wazuh-threatintel-integrations/_search?size=300&q=document.metadata.title:{INTEGRATION}")
    for h in hits[1]["hits"]["hits"]:
        d = h["_source"]["document"]
        if d["metadata"]["title"] == INTEGRATION:
            return d["id"]
    status, answer = api("POST", "/_plugins/_content_manager/integrations",
                         {"resource": {"category": "security", "enabled": True,
                                       "metadata": {"title": INTEGRATION, "author": "MRJABERS",
                                                    "description": "Sarab's rules for misleading text in logs."}}})
    if status not in (200, 201):
        sys.exit(f"could not create the integration: {answer}")
    return answer["message"]


def draft_rules(api):
    query = {"query": {"bool": {"must": [{"term": {"space.name": "draft"}},
                                         {"term": {"document.logsource.product": INTEGRATION}}]}}}
    hits = api("POST", "/wazuh-threatintel-rules/_search?size=100&_source=document.id", query)[1]["hits"]["hits"]
    return [h["_source"]["document"]["id"] for h in hits]


def promote(api, rule_ids):
    """Copies every change waiting in the draft space to the test space, as Wazuh previews it."""
    for _attempt in range(5):                            # the preview can lag a moment behind a change
        changes = api("GET", "/_plugins/_content_manager/promote?space=draft")[1]["changes"]
        status, answer = api("POST", "/_plugins/_content_manager/promote", {"space": "draft", "changes": changes})
        if status != 400:
            break
        time.sleep(2)
    if status not in (200, 201):
        sys.exit(f"promote failed: {answer}")


def rules_in_test(api):
    query = {"query": {"bool": {"must": [{"term": {"space.name": "test"}},
                                         {"term": {"document.logsource.product": INTEGRATION}}]}}}
    answer = api("POST", "/wazuh-threatintel-rules/_search?size=0", query)[1]
    return answer.get("hits", {}).get("total", {}).get("value", 0)


def tested(api, event):
    """Wazuh's standard readers turn the line into fields; then only Sarab's rules are checked.
    The test space holds rules but no readers, so it cannot read raw lines by itself."""
    location, line = raw(event)
    status, answer = api("POST", "/_plugins/_content_manager/logtest/normalization",
                         {"space": "standard", "queue": 1, "location": location, "event": line})
    output = answer.get("message", answer).get("output", {})
    parsed = output.get("wazuh", {}).get("integration", {}).get("category") not in (None, "unclassified")
    status, answer = api("POST", "/_plugins/_content_manager/logtest/detection",
                         {"space": "test", "integration": INTEGRATION_ID, "input": output})
    if status != 200:
        sys.exit(f"detection failed: {answer}")
    detection = answer.get("message", answer)
    titles = sorted(m["rule"]["title"] for m in detection.get("matches", []))
    return parsed, titles


def main():
    global INTEGRATION_ID
    api = Api()
    INTEGRATION_ID = ensure_integration(api)
    if "--reload" in sys.argv or not rules_in_test(api):
        promote(api, load(api))
    caught = 0
    for trick in TRICKS:
        parsed, titles = tested(api, trick.tricked)
        got = bool(titles)
        caught += got
        note = "" if parsed else "   (Wazuh could not read the line, so no rule can see it)"
        _, plain = tested(api, trick.plain)
        print(f"{'CAUGHT ' if got else 'missed '} {trick.id:18} {titles}{note}"
              + (f"   plain version also fires: {plain}" if plain else ""))
    print(f"\nSarab's rules, inside Wazuh, caught {caught} of {len(TRICKS)} tricks.")
    alarms = [(e, t) for e in NORMAL for t in [tested(api, e)[1]] if t]
    print(f"They fired on {len(alarms)} of {len(NORMAL)} normal events.")
    for event, titles in alarms:
        print("   ", ascii(event.get("Image") or event.get("c-uri") or event.get("cs-uri-query"))[-50:], titles)


if __name__ == "__main__":
    main()
