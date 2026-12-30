"""Loads Sarab's events into the lab's Elasticsearch, and downloads Elastic's detection rules."""
import io
import json
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from ecs import document  # noqa: E402
from lab import FILES, call  # noqa: E402
from sarab.normal import NORMAL  # noqa: E402
from sarab.tricks import TRICKS  # noqa: E402

INDEX = "sarab-events"
RULES_COMMIT = "ac02ecf0d4129ee9aacb4d547982ae06c8d5435a"      # elastic/detection-rules, 23 Dec 2026
RULES = FILES / "detection-rules"
FOLDERS = ("windows", "linux", "cross-platform")                # the rules for what Sarab's events show


def all_events():
    """{id: Sarab event}. Ids say what each one is: plain:<trick>, tricked:<trick>, normal:<n>."""
    events = {}
    for t in TRICKS:
        events[f"plain:{t.id}"] = t.plain
        events[f"tricked:{t.id}"] = t.tricked
    for n, e in enumerate(NORMAL, 1):
        events[f"normal:{n}"] = e
    return events


def variant_events():
    """{id: event} for the thousands of variants and harmless events in tools/variants.py."""
    sys.path.insert(0, str(HERE.parent.parent / "tools"))
    from variants import VARIANTS, normal
    events = {f"variant:{name}:{n}": e for name, make in VARIANTS.items() for n, e in enumerate(make())}
    return events | {f"harmless:{n}": e for n, e in enumerate(normal())}


def load_events(events=None, wildcard=()):
    """Loads the events in a new index. wildcard: the fields that get Elastic's type of that name."""
    templates = [{"wide": {"path_match": list(wildcard), "mapping": {"type": "wildcard"}}}] if wildcard else []
    templates.append({"text": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}})
    call("DELETE", f"/{INDEX}")
    status, answer = call("PUT", f"/{INDEX}", {"mappings": {
        "dynamic_templates": templates, "properties": {"@timestamp": {"type": "date"}}}})
    if status != 200:
        sys.exit(f"Could not make the index: {answer}")
    lines = []
    for key, event in (events or all_events()).items():
        lines += [json.dumps({"index": {"_index": INDEX, "_id": key}}), json.dumps(document(event))]
    status, answer = call("POST", "/_bulk?refresh=true", ("\n".join(lines) + "\n").encode())
    if status != 200 or answer.get("errors"):
        sys.exit(f"Could not load the events: {str(answer)[:500]}")
    return len(lines) // 2


def download_rules():
    if not RULES.exists():
        url = f"https://github.com/elastic/detection-rules/archive/{RULES_COMMIT}.tar.gz"
        print("Downloading Elastic's detection rules (Elastic License 2.0, kept in files/, not in Sarab)...")
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read()
        RULES.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for member in tar.getmembers():
                parts = Path(member.name).parts
                if len(parts) > 3 and parts[1] == "rules" and parts[2] in FOLDERS and member.isfile():
                    member.name = str(Path(*parts[2:]))
                    tar.extract(member, RULES, filter="data")
    rules = []
    for path in sorted(RULES.rglob("*.toml")):
        rule = tomllib.loads(path.read_text(encoding="utf-8"))["rule"]
        if rule.get("language") == "eql":
            rules.append({"name": rule["name"], "query": rule["query"], "file": str(path.relative_to(RULES))})
    return rules
