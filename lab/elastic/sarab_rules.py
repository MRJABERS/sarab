"""
Converts Sarab's 14 Sigma rules to Elastic's EQL with pySigma, the way a SOC would
(sigma-cli with the Elasticsearch backend), runs them on Sarab's events and reports what they
catch. Run: python sarab_rules.py
"""
import sys

from events import INDEX, all_events, load_events, variant_events
from lab import call
from queries import RULES, convert

from sarab.tricks import TRICKS


def fired(query):
    status, answer = call("POST", f"/{INDEX}/_eql/search", {"query": query, "size": 10_000})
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
        note = f"; false alarms {normal}" if normal else ""
        print(f"{path.stem:42} caught {', '.join(tricks) or 'NOTHING'}{note}")
    total = sum(k.startswith("tricked:") for k in events)
    print(f"\nSarab's rules, converted for Elastic, caught {len(caught)} of {total} tricks, "
          f"with {len(alarms)} false alarms on {sum(k.startswith('normal:') for k in events)} normal events.")
    print("Missed:", ", ".join(sorted({k.split(':', 1)[1] for k in events if k.startswith('tricked:')} - caught)))


def variants():
    """The same rules on every variant in tools/variants.py."""
    events = variant_events()
    load_events(events)
    fires = {path.name: fired(convert(path)[0]) for path in sorted(RULES.glob("*.yml"))}
    wanted = {t.id: t.fix for t in TRICKS}
    variants = [k for k in events if k.startswith("variant:")]
    missed = [k for k in variants if k not in fires[wanted[k.split(":")[1]]]]
    harmless = [k for k in events if k.startswith("harmless:")]
    alarms = {k for found in fires.values() for k in found if k.startswith("harmless:")}
    print(f"\nVariants: caught {len(variants) - len(missed)} of {len(variants)}, "
          f"with {len(alarms)} false alarms on {len(harmless)} harmless events.")
    for k in missed[:20]:
        print("    missed", k, ascii(next((events[k][f] for f in ("CommandLine", "c-uri", "cs-user-agent")
                                           if f in events[k]), ""))[:150])
    load_events()                                       # leave the small set for Kibana


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
    variants()
