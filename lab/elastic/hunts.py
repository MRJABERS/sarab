"""
Runs the EQL search that Sarab writes for each finding (see docs/output.md). It has to find the event that the finding
came from, and no normal event. Run: python hunts.py
"""
import sys

from events import all_events, load_events
from sarab_rules import fired

from sarab.scan import scan
from sarab.triage import hunt


def main():
    load_events()
    events, bad, count = all_events(), 0, 0
    for key, event in events.items():
        if not key.startswith("tricked:"):
            continue
        for f in scan([(key, event)]).findings:
            found, count = fired(hunt(f)["eql"]), count + 1
            wrong = "REFUSED" if found is None else "MISSED" if key not in found else (
                "FALSE ALARM" if any(k.startswith("normal:") for k in found) else "")
            bad += bool(wrong)
            print(f"{key:32} {f.check:24} {f.field:22} {wrong or 'found'}")
    print(f"\n{count - bad} of {count} searches found their event and no normal event.")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
