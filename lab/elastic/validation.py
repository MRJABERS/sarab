"""
Checks what people paste and import into Elastic, in the real product:

    python validation.py            runs integrations/validation/elastic-live.eql on the test events that come with it
    python validation.py --rules    also imports integrations/elastic/sarab-rules.ndjson into Kibana, switches the rules
                                    on, waits for their alerts, and deletes them again. Needs: lab.py start --kibana

Both have to find SARAB-TEST-01 to 14, and none of the harmless events.
"""
import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from ecs import document
from events import load_events
from lab import KIBANA, call
from sarab_rules import fired

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_validation as build  # noqa: E402

STREAM = "logs-sarabtest-default"                       # a name that the rules read: logs-*
EDGE = "sarab-test-border"


def full(number):
    """A test event with the fields that ecs.py also wants."""
    system, event = build.EVENTS[number][0], build.record(number)
    if system == "web":
        return {"product": "", "category": "proxy", "cs-method": "GET", "c-uri": event["c-uri"],
                "c-useragent": event["cs-user-agent"]}
    return {"product": system, "category": "process_creation", "ParentImage": "", **event}


def search():
    load_events({n: full(n) for n in build.EVENTS})
    found = fired((build.OUT / "elastic-live.eql").read_text(encoding="utf-8"))
    load_events()                                       # leave the small set for Kibana
    return found


def kibana(method, path, body=None):
    status, answer = call(method, path, body, base=KIBANA)
    if status != 200:
        sys.exit(f"Kibana answered {status} to {method} {path}: {str(answer)[:400]}")
    return answer


def import_rules():
    text = (ROOT / "integrations/elastic/sarab-rules.ndjson").read_text(encoding="utf-8")
    # Kibana spreads the first runs of new rules over their interval, so the test uses a short one
    text = text.replace('"interval": "5m"', '"interval": "20s"')
    body = (f'--{EDGE}\r\nContent-Disposition: form-data; name="file"; filename="sarab-rules.ndjson"\r\n'
            f"Content-Type: application/x-ndjson\r\n\r\n{text}\r\n--{EDGE}--\r\n").encode()
    status, answer = call("POST", "/api/detection_engine/rules/_import?overwrite=true", body, base=KIBANA,
                          kind=f"multipart/form-data; boundary={EDGE}")
    print(f"import: status {status}, {answer.get('success_count')} rules, errors {answer.get('errors')}")
    return [json.loads(line)["rule_id"] for line in text.splitlines()], answer.get("success_count")


def alerts():
    now = datetime.now(UTC).isoformat()
    lines = []
    for n in build.EVENTS:
        lines += ['{"create": {}}', json.dumps(document(full(n)) | {"@timestamp": now})]
    status, answer = call("POST", f"/{STREAM}/_bulk?refresh=true", ("\n".join(lines) + "\n").encode())
    if status != 200 or answer.get("errors"):
        sys.exit(f"Could not load the events: {str(answer)[:400]}")
    kibana("POST", "/api/detection_engine/index")
    ids, count = import_rules()
    pairs = set()
    try:
        kibana("POST", "/api/detection_engine/rules/_bulk_action",
               {"action": "enable", "query": 'alert.attributes.tags: "Sarab"'})
        for _ in range(24):                             # two minutes at most
            time.sleep(5)
            _, answer = call("POST", "/.alerts-security.alerts-default/_search?ignore_unavailable=true",
                             {"size": 500, "query": {"terms": {"kibana.alert.rule.rule_id": ids}}})
            pairs = {(re.search(r"SARAB-TEST-(\d\d)", json.dumps(h["_source"]))[1],
                      h["_source"]["kibana.alert.rule.rule_id"]) for h in answer["hits"]["hits"]}
            if len(pairs) >= len(ids):
                break
        time.sleep(10)                                  # a late false alarm would come now
    finally:
        kibana("POST", "/api/detection_engine/rules/_bulk_action",
               {"action": "delete", "query": 'alert.attributes.tags: "Sarab"'})
        call("DELETE", f"/_data_stream/{STREAM}")
        call("POST", "/.alerts-security.alerts-default/_delete_by_query?refresh=true",
             {"query": {"terms": {"kibana.alert.rule.rule_id": ids}}})
    wanted = set(zip(sorted(build.RULE), ids, strict=True))
    for n, _ in sorted(wanted - pairs):
        print(f"missed: {n} {build.expected(n)}")
    for n, rule in sorted(pairs - wanted):
        print(f"unexpected: {n} set off {rule}")
    left = kibana("GET", "/api/detection_engine/rules/_find?filter=alert.attributes.tags:%22Sarab%22")["total"]
    print(f"{len(pairs)} alerts; rules left after deleting them: {left}")
    return count == len(ids) and left == 0 and pairs == wanted


def main():
    found = search()
    print(f"search: found {sorted(found) if found is not None else 'nothing, Elasticsearch refused it'}")
    good = found == set(build.RULE)
    if "--rules" in sys.argv:
        good = alerts() and good
    print("PASS" if good else "FAIL")
    return not good


if __name__ == "__main__":
    sys.exit(main())
