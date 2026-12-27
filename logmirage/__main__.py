"""python -m logmirage --sigma PATH   tests the tricks and writes report.html"""
import argparse
import json
import sys
from pathlib import Path

from .engine_check import check
from .matcher import load_rules
from .measure import false_alarms, measure
from .normal import NORMAL
from .report import build, text_summary
from .tricks import TRICKS

OUR_RULES = Path(__file__).resolve().parent.parent / "rules"


def export(path):
    """All made-up events, one JSON object per line, to load into your own SIEM lab."""
    rows = [{"logmirage": f"{t.id}/{kind}", **e} for t in TRICKS
            for kind, e in (("plain", t.plain), ("tricked", t.tricked))]
    rows += [{"logmirage": "normal", **e} for e in NORMAL]
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    print(f"{len(rows)} events written to {path}")


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")      # Arabic in the Windows console
    ap = argparse.ArgumentParser(prog="logmirage", description="Tests whether Arabic and right-to-left "
                                 "text can hide an attack from Sigma rules and from the person reading the log.")
    ap.add_argument("--sigma", help="folder with a copy of github.com/SigmaHQ/sigma")
    ap.add_argument("--out", default="report.html")
    ap.add_argument("--export", metavar="FILE", help="write the made-up events as JSON lines")
    ap.add_argument("--check-engine", action="store_true", help="check our matcher on Sigma's own sample events")
    a = ap.parse_args(argv)
    if not (a.sigma or a.export):
        ap.error("give --sigma, --export or both")
    if a.export:
        export(a.export)
    if not a.sigma:
        return 0
    rules_folder = Path(a.sigma) / "rules"
    if not rules_folder.is_dir():
        ap.error(f"no 'rules' folder in {a.sigma}")
    public, problems = load_rules(rules_folder)
    ours, _ = load_rules(OUR_RULES)
    print(f"{len(public)} public rules loaded, {len(problems)} could not be read\n")
    if not public:
        ap.error("no Windows process or file rules found there")
    if a.check_engine:
        good, bad, blocked = check(public, a.sigma)
        print(f"Engine check: {good} of {good + len(bad)} sample events matched the right rule, "
              f"{len(blocked)} were missing or blocked (antivirus can do this)")
        for title, why in bad:
            print(f"    {title}: {why}")
        print()
    results = measure(public, ours)
    print(text_summary(results))
    unchecked = max(r.unchecked for r in results)
    if unchecked:
        print(f"\n{unchecked} public rules use something LogMirage can't check yet, so they were left out")
    public_alarms, our_alarms = false_alarms(public), false_alarms(ours)
    print(f"\nFalse alarms on {len(NORMAL)} normal events: public rules {len(public_alarms)}, "
          f"suggested rules {len(our_alarms)}")
    Path(a.out).write_text(build(results, len(public), public_alarms, our_alarms), encoding="utf-8")
    print(f"Report: {Path(a.out).resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
