"""
Converts Sarab's 12 Sigma rules to Elastic's EQL with pySigma, the way a SOC would
(sigma-cli with the Elasticsearch backend), runs them on Sarab's events and reports what they
catch. Run: python sarab_rules.py
"""
import sys

from events import INDEX, all_events, load_events
from lab import call
from queries import RULES, convert


def fired(query):
    status, answer = call("POST", f"/{INDEX}/_eql/search", {"query": query, "size": 1000})
    if status != 200:
        return None
    return {e["_id"] for e in answer["hits"].get("events", [])}


def main():
    load_events()
    events = all_events()
    caught, alarms = set(), set()
    print(f"{'rule':42} result")
    for path in sorted(RULES.glob("*.yml")):
        query, error = convert(path)
        if error:
            print(f"{path.stem:42} NOT CONVERTED: {error[:90]}")
            continue
        found = fired(query)
        if found is None:
            print(f"{path.stem:42} ELASTICSEARCH REFUSED IT")
            continue
        tricks = sorted(k.split(":", 1)[1] for k in found if k.startswith("tricked:"))
        normal = sorted(k for k in found if k.startswith("normal:"))
        plain = sorted(k for k in found if k.startswith("plain:"))
        if plain:
            print(f"{'':42} ALSO FIRED ON THE PLAIN VERSION: {plain}")
        caught |= set(tricks)
        alarms |= set(normal)
        alarms = f"; false alarms {normal}" if normal else ""
        print(f"{path.stem:42} caught {', '.join(tricks) or 'NOTHING'}{alarms}")
    total = sum(k.startswith("tricked:") for k in events)
    print(f"\nSarab's rules, converted for Elastic, caught {len(caught)} of {total} tricks, "
          f"with {len(alarms)} false alarms on {sum(k.startswith('normal:') for k in events)} normal events.")
    print("Missed:", ", ".join(sorted({k.split(':', 1)[1] for k in events if k.startswith('tricked:')} - caught)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
