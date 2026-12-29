"""
Runs Elastic's own EQL detection rules for Windows, Linux and cross-platform on Sarab's events,
and reports which attacks each trick hides. Run: python compare.py
"""
import json
import re
import time

from events import INDEX, all_events, download_rules, load_events
from lab import FILES, call
from queries import field_type

UNKNOWN = re.compile(r"Unknown column \[([^\]]+)\]")


def search(rule):
    return call("POST", f"/{INDEX}/_eql/search", {"query": rule["query"], "size": 1000})


def add_missing_fields(rules):
    """Rules ask for fields Sarab's events never have (dns.question.name...). Add them, empty, with the
    right type. Elasticsearch may name only some missing fields at a time, so repeat until none are left."""
    added = set()
    for _ in range(5):
        missing = set()
        for rule in rules:
            status, answer = search(rule)
            if status != 200:
                missing |= set(UNKNOWN.findall(str(answer))) - added
        if not missing:
            break
        call("PUT", f"/{INDEX}/_mapping", {"properties": {f: {"type": field_type(f)} for f in sorted(missing)}})
        added |= missing
    return len(added)


def matches(rule):
    """Ids of the events a rule fires on, or None if Elasticsearch could not run it."""
    status, answer = search(rule)
    if status != 200:
        return None
    hits = answer["hits"]
    events = hits.get("events", []) + [e for s in hits.get("sequences", []) for e in s["events"]]
    return {e["_id"] for e in events}


def run():
    rules = download_rules()
    print(f"Loaded {load_events()} events. {len(rules)} of Elastic's EQL rules.", flush=True)
    print(f"Added {add_missing_fields(rules)} fields the rules use but Sarab's events lack.", flush=True)
    fired, failed, slow = {}, [], []
    for rule in rules:
        start = time.time()
        found = matches(rule)
        if time.time() - start > 5:
            slow.append((round(time.time() - start), rule["name"]))
        if found is None:
            failed.append(rule["name"])
        for key in found or ():
            fired.setdefault(key, []).append(rule["name"])
    return {"rules": len(rules), "fired": fired, "failed": failed, "slow": slow}


def report(result):
    events = all_events()
    fired = result["fired"]
    tricks = [k.split(":", 1)[1] for k in events if k.startswith("plain:")]
    hidden = []
    for trick in tricks:
        plain, tricked = set(fired.get(f"plain:{trick}", [])), set(fired.get(f"tricked:{trick}", []))
        lost = sorted(plain - tricked)
        if lost:
            hidden.append(trick)
        print(f"{'HIDDEN' if lost else 'same  '} {trick:18} plain {len(plain)}, tricked {len(tricked)}")
        for name in lost:
            print(f"         lost: {name}")
        for name in sorted(tricked - plain):
            print(f"         new:  {name}")
    caught = sum(1 for t in tricks if fired.get(f"plain:{t}"))
    alarms = {k: v for k, v in fired.items() if k.startswith("normal:")}
    print(f"\nElastic's rules caught {caught} of {len(tricks)} plain attacks. "
          f"A trick hid an alert in {len(hidden)}: {', '.join(hidden) or 'none'}.")
    print(f"They fired on {len(alarms)} of {sum(k.startswith('normal:') for k in events)} normal events.")
    for key, names in alarms.items():
        print(f"    {key}: {sorted(set(names))}")
    print(f"{len(result['failed'])} of {result['rules']} rules could not run on these events.")
    for seconds, name in result["slow"]:
        print(f"    slow ({seconds}s): {name}")


if __name__ == "__main__":
    result = run()
    (FILES / "elastic-result.json").write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    report(result)
