"""
Loads Sarab's 14 rules and its Apache decoder into the lab's Wazuh, translated to Wazuh's field names, and
reports whether Wazuh then catches each trick. Run: python load_rules.py

Wazuh renames log fields when it reads them (CommandLine becomes process.command_line),
so the same rule needs Wazuh's names. The detection patterns are Sarab's own, unchanged.
"""
import hashlib
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from api import Api
from decoders import APACHE, MESSAGE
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


def load_decoders(api):
    """Puts Sarab's two decoders in the draft space and makes the first one the place every line starts."""
    query = {"query": {"bool": {"must": [{"term": {"space.name": "draft"}}]}}}
    policy = api("POST", "/wazuh-threatintel-policies/_search", query)[1]["hits"]["hits"][0]["_source"]["document"]
    if policy.get("root_decoder"):                      # a decoder in use cannot be deleted
        api("PUT", "/_plugins/_content_manager/policy/draft", {"resource": {**policy, "root_decoder": None}})
    for old in api("POST", "/wazuh-threatintel-decoders/_search?size=50", query)[1]["hits"]["hits"]:
        document = old["_source"]["document"]
        if document["name"].startswith("decoder/sarab-"):
            api("DELETE", f"/_plugins/_content_manager/decoders/{document['id']}")
    ids = []
    for decoder in (MESSAGE, APACHE):
        status, answer = api("POST", "/_plugins/_content_manager/decoders",
                             {"integration": INTEGRATION_ID, "resource": decoder})
        if status not in (200, 201):
            sys.exit(f"{decoder['name']}: {answer}")
        ids.append(answer["message"])
    status, answer = api("PUT", "/_plugins/_content_manager/policy/draft",
                         {"resource": {**policy, "root_decoder": ids[0]}})
    if status not in (200, 201):
        sys.exit(f"the decoder could not be made the first one: {answer}")


def draft_rules(api):
    query = {"query": {"bool": {"must": [{"term": {"space.name": "draft"}},
                                         {"term": {"document.logsource.product": INTEGRATION}}]}}}
    hits = api("POST", "/wazuh-threatintel-rules/_search?size=100&_source=document.id", query)[1]["hits"]["hits"]
    return [h["_source"]["document"]["id"] for h in hits]


def promote(api):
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


def ask(api, path, body):
    """The answer from Wazuh's log test. A busy Wazuh sometimes refuses; that must not count as a miss."""
    for wait in (0, 1, 3, 10, 20):
        time.sleep(wait)
        status, answer = api("POST", f"/_plugins/_content_manager/logtest/{path}", body)
        message = answer.get("message")
        if status == 200 and isinstance(message, dict) and (path == "detection" or message.get("output")):
            return message
    sys.exit(f"Wazuh did not answer: {status} {answer}")


def tested(api, event):
    """(who read the line, rules that fired). Wazuh's standard decoders turn the line into fields. If they
    cannot, Sarab's Apache decoder tries. Then only Sarab's rules are checked."""
    location, line = raw(event)
    for space in ("standard", "test"):
        reader = "Wazuh" if space == "standard" else "Sarab"
        output = ask(api, "normalization", {"space": space, "queue": 1, "location": location, "event": line})["output"]
        if space == "standard" and output.get("wazuh", {}).get("integration", {}).get("category") \
                not in (None, "unclassified"):
            break
    if not any(name in output for name in ("process", "url", "file")):
        reader = "nobody"
    detection = ask(api, "detection", {"space": "test", "integration": INTEGRATION_ID, "input": output})
    titles = sorted(m["rule"]["title"] for m in detection.get("matches", []))
    return reader, titles


def variants(api, each=20):
    """A spread of the thousands of variants in tools/variants.py: about 20 of every trick."""
    sys.path.insert(0, str(HERE.parent.parent / "tools"))
    from variants import VARIANTS
    jobs = []
    for trick in TRICKS:
        events = list(VARIANTS[trick.id]())
        jobs += [(trick.id, e) for e in events[::max(1, len(events) // each)][:each]]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda job: tested(api, job[1])[1], jobs))
    missed = [(name, raw(e)[1][-90:]) for (name, e), titles in zip(jobs, results, strict=True) if not titles]
    print(f"Variants: caught {len(jobs) - len(missed)} of {len(jobs)}.")
    for name, line in missed[:20]:
        print(f"    missed {name}: {ascii(line)}")


def fingerprint():
    """Of everything this script loads, so a changed rule is never tested in its old form."""
    parts = [path.read_bytes() for path in sorted(RULES.glob("*.yml"))]
    parts += [(HERE / name).read_bytes() for name in ("wazuh_patterns.py", "decoders.py")]
    return hashlib.sha256(b"\0".join(parts)).hexdigest()


def main():
    global INTEGRATION_ID
    api = Api()
    INTEGRATION_ID = ensure_integration(api)
    now, loaded = fingerprint(), HERE / "files" / "loaded-rules.txt"
    before = loaded.read_text(encoding="ascii") if loaded.exists() else ""
    if "--reload" in sys.argv or before != now or not rules_in_test(api):
        print("Loading the rules...")
        load(api)
        load_decoders(api)
        promote(api)
        loaded.write_text(now, encoding="ascii")
    else:
        print("Wazuh has these rules already.")
    caught = 0
    with ThreadPoolExecutor(4) as pool:
        tricked = list(pool.map(lambda t: tested(api, t.tricked), TRICKS))
        untouched = list(pool.map(lambda t: tested(api, t.plain)[1], TRICKS))
        normal = list(pool.map(lambda e: tested(api, e)[1], NORMAL))
    for trick, (reader, titles), plain in zip(TRICKS, tricked, untouched, strict=True):
        got = bool(titles)
        caught += got
        note = "" if reader == "Wazuh" else f"   (read by: {reader})"
        print(f"{'CAUGHT ' if got else 'missed '} {trick.id:18} {titles}{note}"
              + (f"   plain version also fires: {plain}" if plain else ""))
    print(f"\nSarab's rules, inside Wazuh, caught {caught} of {len(TRICKS)} tricks.")
    variants(api)
    alarms = [(e, t) for e, t in zip(NORMAL, normal, strict=True) if t]
    print(f"They fired on {len(alarms)} of {len(NORMAL)} normal events.")
    for event, titles in alarms:
        print("   ", ascii(event.get("Image") or event.get("c-uri") or event.get("cs-uri-query"))[-50:], titles)


if __name__ == "__main__":
    main()
