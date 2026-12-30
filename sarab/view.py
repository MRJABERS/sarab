"""What the web page shows, as plain data. The local page (web.py) and the browser-only page (site/) share it."""
from .advice import ADVICE
from .checks import CHECKS
from .scan import scan
from .tricks import TRICKS


def result(records):
    report = scan(records, limit=500)
    used = {f.check for f in report.findings}
    return {"problem": report.problem, "records": report.records, "total": report.total, "counts": dict(report.counts),
            "findings": [f.as_dict() for f in report.findings],
            "checks": {c.id: {"title": c.title, "why": c.why, "title_ar": c.title_ar, "why_ar": c.why_ar,
                           "todo": ADVICE[c.id].todo, "todo_ar": ADVICE[c.id].todo_ar,
                           "technique": f"{ADVICE[c.id].technique} {ADVICE[c.id].name}", "url": ADVICE[c.id].url}
                       for c in CHECKS if c.id in used}}


# The hash of the EICAR test file: harmless, and every antivirus reports it on purpose. See https://www.eicar.org
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


SHOWN = ("CommandLine", "cs-user-agent", "c-uri", "ParentImage", "User")


def example():
    for i, t in enumerate(TRICKS, 1):
        fields = {k: v for k, v in t.tricked.items() if k in SHOWN}
        if i == 1:                                      # as Sysmon writes it when a program starts
            fields = {"UtcTime": "2026-12-29 08:14:37.201", "Computer": "LAB-PC7", "Image": t.tricked["Image"],
                      **fields, "Hashes": f"SHA256={EICAR.upper()}"}
        yield f"line {i}", fields
