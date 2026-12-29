"""
Checks our rule matcher against Sigma's own sample events, where the right answer is known:
each sample folder names the rule that must match its event.
"""
import json
from pathlib import Path

import yaml

from .matcher import YAML_LOADER, Unsupported

CATEGORY = {1: "process_creation", 4688: "process_creation", 11: "file_event"}


def flatten(event):
    """One Windows event -> flat event, or None for event types we don't handle."""
    number = event["System"]["EventID"]
    category = CATEGORY.get(number["#text"] if isinstance(number, dict) else number)
    data = event.get("EventData") or {}
    if category is None:
        return None
    if "NewProcessName" in data:                        # Windows' own process event uses other names
        data = {**data, "Image": data["NewProcessName"], "ParentImage": data.get("ParentProcessName")}
    return {"product": "windows", "category": category, **data}


def sample_events(path):
    """A sample file can hold several events, one JSON object after another."""
    text, pos, out = Path(path).read_text(encoding="utf-8-sig").strip(), 0, []
    while pos < len(text):
        item, pos = json.JSONDecoder().raw_decode(text, pos)
        while pos < len(text) and text[pos].isspace():
            pos += 1
        out += [flatten(e["Event"]) for e in (item if isinstance(item, list) else [item])]
    return [e for e in out if e]


def check(rules, sigma_folder):
    """Returns (how many matched as expected, [(rule title, reason)] that did not, [unreadable samples])."""
    by_id, good, bad, blocked = {r.id: r for r in rules}, 0, [], []
    for info in sorted(Path(sigma_folder, "regression_data", "rules", "windows").rglob("info.yml")):
        info_data = yaml.load(info.read_text(encoding="utf-8"), YAML_LOADER)  # noqa: S506 (YAML_LOADER is a SafeLoader)
        for meta in info_data["rule_metadata"]:
            rule, sample = by_id.get(str(meta["id"])), info.parent / f"{meta['id']}.json"
            if rule is None:
                continue
            try:
                events = [e for e in sample_events(sample) if e["category"] == rule.category]
            # Missing, or blocked by antivirus because it looks like an attack.
            except OSError:
                blocked.append(rule.title)
                continue
            if not events:
                continue
            try:                                        # the rule must match at least one of them
                ok, why = any(rule.matches(e) for e in events), "did not match"
            except Unsupported as e:
                ok, why = False, f"unsupported: {e}"
            if ok:
                good += 1
            else:
                bad.append((rule.title, why))
    return good, bad, blocked
