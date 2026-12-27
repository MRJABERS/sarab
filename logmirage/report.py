"""Writes one self-contained HTML page. No scripts, and nothing is loaded from the internet."""
import html
import re

from .display import is_special, reveal, specials
from .normal import NORMAL

CSS = """
:root{--bg:#f6f4ef;--card:#fff;--ink:#1d2430;--soft:#5d6675;--line:#d9d5ca;--bad:#b3261e;--good:#1f7a4d;--mark:#8a5a00}
@media(prefers-color-scheme:dark){:root{--bg:#14181f;--card:#1d232d;--ink:#e8eaee;--soft:#a3acba;--line:#363e4b;
--bad:#ff8a80;--good:#6fd3a0;--mark:#f0bd5b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",Tahoma,sans-serif}
main{max-width:900px;margin:auto;padding:32px 20px 64px}h1{margin:0;font-size:30px}h2{margin:0 0 4px;font-size:21px}
p{margin:6px 0;max-width:70ch}.soft{color:var(--soft)}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:18px 0}
.row{display:grid;grid-template-columns:170px 1fr;gap:4px 14px;margin:10px 0;align-items:baseline}
.row>:nth-child(odd){color:var(--soft)}
code{font:17px/1.6 Consolas,"Courier New",monospace;direction:ltr;overflow-wrap:anywhere}
.ch{color:var(--mark);border:1px solid;border-radius:4px;padding:0 4px;font-size:13px;white-space:nowrap}
.bad{color:var(--bad);font-weight:600}.good{color:var(--good);font-weight:600}ul{margin:4px 0;padding-left:20px}
@media(max-width:600px){.row{grid-template-columns:1fr}}
"""


def true_order(text):
    """The stored text in its real order. Each part gets its own <bdi>, so Arabic stays readable
    but can no longer change where its neighbours are drawn. Special characters are spelled out."""
    out = []
    for part in re.split(r"([\s\\/]+)", text):
        run = ""
        for ch in part:
            if is_special(ch):
                if run:
                    out.append(f"<bdi>{html.escape(run)}</bdi>")
                    run = ""
                out.append(f'<span class="ch">U+{ord(ch):04X}</span>')
            else:
                run += ch
        if run:
            out.append(f"<bdi>{html.escape(run)}</bdi>" if run.strip() else html.escape(run))
    return "".join(out)


def _rules(rules):
    if not rules:
        return '<span class="soft">none</span>'
    return "<ul>" + "".join(f"<li>{html.escape(r.title)} ({html.escape(r.level)})</li>" for r in rules) + "</ul>"


def _section(r):
    t = r.trick
    good = "good" if r.verdict == "still caught" else "bad"
    fix = (_rules(r.ours) if t.fix else "No rule: normal copies look the same. The fix is in the log viewer, "
           "which should keep each part separate, as the second line above does.")
    chars = ", ".join(html.escape(c) for c in specials(t.show)) or "none"
    return f"""<section><h2>{html.escape(t.name)}</h2><p>{html.escape(t.how)}</p>
<div class="row"><span>What you see</span><code dir="ltr"><bdi dir="ltr">{html.escape(t.show)}</bdi></code>
<span>What is really there</span><code dir="ltr">{true_order(t.show)}</code>
<span>Special characters</span><span>{chars}</span></div>
<div class="row"><span>Public rules, plain</span><div>{_rules(r.plain)}</div>
<span>Public rules, with trick</span><div>{_rules(r.tricked)}</div>
<span>Result</span><span class="{good}">{r.verdict}</span>
<span>Suggested rule</span><div>{fix}</div></div></section>"""


def _alarms(found):
    if not found:
        return "none"
    return "<ul>" + "".join(
        f"<li><code>{true_order(e.get('TargetFilename') or e['CommandLine'])}</code>: "
        f"{html.escape(', '.join(r.title for r in rules))}</li>" for e, rules in found) + "</ul>"


def build(results, public_count, public_alarms, our_alarms):
    hidden = sum(r.verdict == "hidden by the trick" for r in results)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LogMirage report</title><style>{CSS}</style></head><body><main>
<h1>LogMirage report</h1>
<p>{len(results)} tricks tested against {public_count} public Sigma rules. {hidden} of them hid an attack
that the rules catch when it is written plainly.</p>
<p class="soft">All events are made up. Results depend on the rules, and on how your SIEM draws and cleans text.</p>
{''.join(_section(r) for r in results)}
<section><h2>False alarms</h2><p>Checked on {len(NORMAL)} made-up normal events from an Arabic-speaking office.</p>
<div class="row"><span>Public rules</span><div>{_alarms(public_alarms)}</div>
<span>Suggested rules</span><div>{_alarms(our_alarms)}</div></div></section>
</main></body></html>"""


def text_summary(results):
    lines = []
    for r in results:
        lines += [f"{r.trick.name}: {r.verdict}", f"    really there: {reveal(r.trick.show)}",
                  f"    public rules: {len(r.plain)} catch the plain version, {len(r.tricked)} with the trick",
                  f"    suggested rules that catch it: {len(r.ours)}"]
    return "\n".join(lines)
