"""Ready-made rule packs: Sarab's Sigma rules converted for each SIEM (see tools/build_rule_packs.py)."""
import json
from pathlib import Path

FOLDER = Path(__file__).with_name("packs")
COMMENT = {"splunk": "```", "qradar": "--"}         # how each query language writes a comment line
ENDING = {"splunk": ".spl", "elastic-eql": ".eql", "elastic-lucene": ".lucene", "defender": ".kql",
          "sentinel-web": ".kql", "qradar": ".aql", "cortex": ".xql"}


def targets():
    return sorted(p.stem for p in FOLDER.glob("*.json"))


def load(target):
    path = FOLDER / f"{target}.json"
    if not path.exists():
        raise KeyError(target)
    return json.loads(path.read_text(encoding="utf-8"))


def comment(target, text):
    mark = COMMENT.get(target, "//")
    return f"{mark} {text} {mark}" if mark == "```" else f"{mark} {text}"


def render(pack):
    """The whole pack as text: each rule's query with its title and level above it."""
    t = pack["target"]
    lines = [comment(t, f"Sarab rules for {pack['title']}. {pack['fields']}"),
             comment(t, f"Converted with {pack['converter']} on {pack['built']}. "
                        "Test them on your own logs first."), ""]
    for rule in pack["rules"]:
        lines.append(comment(t, f"{rule['title']} ({rule['level']}, Sigma id {rule['id']})"))
        lines.append(rule["query"] if "query" in rule else comment(t, f"Not converted: {rule['error']}"))
        lines.append("")
    return "\n".join(lines)


def write(pack, folder):
    """One file per rule. Returns how many were written."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    ending = ENDING.get(pack["target"], ".txt")
    written = 0
    for rule in pack["rules"]:
        if "query" in rule:
            name = Path(rule["file"]).stem + ending
            (folder / name).write_text(comment(pack["target"], rule["title"]) + "\n" + rule["query"] + "\n",
                                       encoding="utf-8")
            written += 1
    return written
