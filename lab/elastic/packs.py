"""
Runs the ready-made packs of `sarab rules`, exactly as they are given to people, in Elasticsearch: the EQL pack
as EQL searches, and the Lucene pack as Kibana's search box sends it. Run: python packs.py

Elastic stores a command line and a web address as the type "wildcard", and the other two fields as "keyword".
Patterns can behave differently on each, so everything runs twice: as Elastic does it, and with "keyword" only.
"""
import sys

from events import INDEX, all_events, load_events, variant_events
from lab import call

from sarab import packs
from sarab.tricks import TRICKS

WILDCARD = ("process.command_line", "url.original")
WANTED = {t.id: t.fix for t in TRICKS}


# A name with a direction mark that changes nothing you see. The scanner draws the name and knows; a pattern cannot.
KNOWN_ALARM = "direction_control_in_program_name.yml"


def searches(target, query):
    """(path, body) of the search for one query of a pack."""
    if target == "elastic-eql":
        return f"/{INDEX}/_eql/search", {"query": query, "size": 10_000}
    return f"/{INDEX}/_search", {"size": 10_000, "_source": False, "query": {
        "query_string": {"query": query, "analyze_wildcard": True}}}


def fired(target, query):
    """(ids of the events the query finds, None) or (empty, why Elasticsearch refused it)."""
    status, answer = call("POST", *searches(target, query))
    if status != 200:
        return set(), str(answer.get("error"))[:300]
    if answer.get("timed_out") or answer.get("_shards", {}).get("failed"):
        return set(), f"incomplete answer: {str(answer.get('_shards'))[:300]}"
    hits = answer["hits"]
    return {e["_id"] for e in hits.get("events", hits.get("hits", []))}, None


def trick(key):
    return key.split(":")[1]


def run(target, events):
    """What a pack finds in the events that are loaded: a dictionary of numbers and lists."""
    found, refused = {}, {}
    for rule in packs.load(target)["rules"]:
        found[rule["file"]], error = fired(target, rule["query"])
        if error:
            refused[rule["file"]] = error
    bad = [k for k in events if k.startswith(("tricked:", "variant:"))]
    good = [k for k in events if k.startswith(("plain:", "normal:", "harmless:"))]
    return {"refused": refused, "bad": len(bad), "missed": [k for k in bad if k not in found[WANTED[trick(k)]]],
            "good": len(good), "alarms": sorted((k, f) for f, keys in found.items() for k in keys if k in set(good))}


def main():
    sets = {"tricks": all_events(), "variants": variant_events()}
    problems = 0
    print(f"{'pack':15} {'fields':9} {'events':9} {'caught':>13} {'false alarms':>13}")
    for fields, wildcard in (("elastic's", WILDCARD), ("keyword", ())):
        for name, events in sets.items():
            load_events(events, wildcard)
            for target in ("elastic-eql", "elastic-lucene"):
                r = run(target, events)
                caught = f"{r['bad'] - len(r['missed'])}/{r['bad']}"
                print(f"{target:15} {fields:9} {name:9} {caught:>13} {len(r['alarms']):>4} of {r['good']}", flush=True)
                for file, why in r["refused"].items():
                    print(f"    REFUSED {file}: {why}")
                for key in r["missed"][:10]:
                    print(f"    missed {key}")
                for key, file in r["alarms"][:10]:
                    print(f"    false alarm {key}: {file}")
                problems += len(r["refused"]) + len(r["missed"]) + sum(f != KNOWN_ALARM for _, f in r["alarms"])
    load_events()                                       # leave the small set for Kibana
    return 1 if problems else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
