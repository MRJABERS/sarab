"""
Builds integrations/validation/: harmless test events, and for each SIEM one text to paste that says PASS or FAIL.
docs/siem-validation.md explains how to use them.

    python tools/build_validation.py            writes the files
    python tools/build_validation.py --check    stops with an error if they are not what the rules give now

Every event has a number, SARAB-TEST-01 to 14 for the 14 rules and from 91 for harmless ones that must stay quiet. The
queries are the ones in sarab/packs, not copies of them, so a pass says something about what you import.
"""
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import packs  # noqa: E402

OUT = ROOT / "integrations" / "validation"
RULES = sorted(p.name for p in (ROOT / "sarab" / "rules").glob("*.yml"))
FOLDER = "C:\\Temp\\sarab-test\\"
BLANK = "\u3164" * 3
# number: (where it can run, field, text). Nothing here does anything: rem and true ignore what follows them.
EVENTS = {
    "01": ("windows", "command", "sar\u0665b"),
    "02": ("windows", "command", "nc -p \u0664\u0664\u0664\u0664"),
    "03": ("windows", "command", "sar\u0640ab"),
    "04": ("windows", "program", f"_invoice.pdf{BLANK}.exe"),
    "05": ("web", "address", "?f=invoice%E2%80%AEfdp.exe"),
    "06": ("linux", "command", "_invoice\u202efdp.sh"),
    "07": ("windows", "program", "_invoice\u202efdp.exe"),
    "08": ("web", "agent", "sar\u200cab"),
    "09": ("windows", "command", "sar\u200cab"),
    "10": ("windows", "command", "powershell \u2013NoLogo"),
    "11": ("windows", "command", "s\u0430rab"),
    "12": ("windows", "command", "robocopy \u0627\u0644\u0645\u0635\u062f\u0631 \u0627\u0644\u0647\u062f\u0641 /MIR"),
    "13": ("linux", "command", "\x1b[2K"),
    "14": ("windows", "command", "http://\uff11\uff10.example/"),
    "91": ("windows", "command", "\u062a\u0642\u0631\u064a\u0631 \u0627\u0644\u0645\u0628\u064a\u0639\u0627\u062a "
                                 "\u0662\u0660\u0662\u0666.docx"),
    "92": ("windows", "command", "\u0646\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"),           # Persian
    "93": ("windows", "command", "copy \u0627\u0644\u0645\u0635\u062f\u0631 \u0627\u0644\u0647\u062f\u0641"),
    "94": ("windows", "command", "caf\u00e9 10\u00a0\u20ac \u2013 na\u00efve"),
    "95": ("windows", "program", "_\u062a\u0642\u0631\u064a\u0631.exe"),
    "96": ("web", "address", "?q=%D8%AA%D9%82%D8%B1%D9%8A%D8%B1"),
}
RULE = dict(zip(sorted(EVENTS)[:14], RULES, strict=True))


def record(number):
    """The event as Sysmon or a web server writes it, with Sarab's field names."""
    system, field, text = EVENTS[number]
    name = f"SARAB-TEST-{number}"
    if system == "web":
        return {"c-uri": f"/{name}{text}" if field == "address" else f"/{name}",
                "cs-user-agent": f"{name} {text}" if field == "agent" else name}
    if field == "program":
        path = f"{FOLDER}{name}{text}"
        return {"Image": path, "CommandLine": f'"{path}"'}
    if system == "linux":
        return {"Image": "/usr/bin/true", "CommandLine": f"true {name}{'' if text[0] == '_' else ' '}{text}"}
    return {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": f"cmd.exe /d /c rem {name} {text}"}


def coded(text):
    """Only ASCII, so nothing hidden can get lost between this file and the SIEM."""
    return quote(text, safe=" /:._-=")


def expected(number):
    return RULE[number].removesuffix(".yml") if number in RULE else "none"


def rows(systems=("windows", "linux", "web")):
    return [n for n in sorted(EVENTS) if EVENTS[n][0] in systems]


def queries(target):
    return [(r["file"].removesuffix(".yml"), r["query"]) for r in packs.load(target)["rules"] if "query" in r]


# --- Microsoft: Defender XDR and Sentinel

def kql_hits(conditions):
    return ("let Hits = union\n" + ",\n".join(f'  (Events | {c} | extend Rule = "{name}")' for name, c in conditions)
            + ";\n")


def condition(query):
    return query.split("\n| ", 1)[1]


def kql_offline():
    lines = [", ".join(json.dumps(v) for v in (n, expected(n), *(coded(record(n).get(f, "")) for f in (
        "CommandLine", "Image", "c-uri", "cs-user-agent")))) for n in rows()]
    return (
        "// Sarab: do its 14 rules work in this product's own engine? Needs no logs. Every line must say PASS.\n"
        "let Coded = datatable(Id:string, Expect:string, C:string, P:string, U:string, A:string) [\n  "
        + ",\n  ".join(lines) + "\n];\n"
        "let Events = Coded | extend ProcessCommandLine = url_decode(C), FolderPath = url_decode(P), "
        "Url = url_decode(U), HttpUserAgent = url_decode(A);\n"
        + kql_hits([(n, condition(q)) for t in ("defender", "sentinel-web") for n, q in queries(t)])
        + "Coded | join kind=leftouter (Hits | summarize Got = strcat_array(make_set(Rule), \", \") by Id) on Id\n"
        '| extend Got = iff(isempty(Got), "none", Got)\n'
        '| project Result = iff(Got == Expect, "PASS", "FAIL"), Id, Expect, Got\n| order by Result asc, Id asc\n')


LIVE = {
    "defender": ("Defender XDR, and Sentinel with the Defender XDR connector", "defender", ("windows", "linux"),
                 "DeviceProcessEvents\n| where Timestamp > ago(1d)\n"
                 "| project Seen = Timestamp, ProcessCommandLine, FolderPath"),
    "sentinel-security": ("Sentinel with Windows event 4688", "defender", ("windows",),
                          "SecurityEvent\n| where TimeGenerated > ago(1d) and EventID == 4688\n"
                          "| project Seen = TimeGenerated, ProcessCommandLine = CommandLine, "
                          "FolderPath = NewProcessName"),
    "sentinel-web": ("Sentinel with web logs", "sentinel-web", ("web",),
                     "_Im_WebSession(starttime=ago(1d))\n| project Seen = TimeGenerated, Url, HttpUserAgent"),
}


def kql_live(kind):
    title, pack, systems, table = LIVE[kind]
    text = "strcat(Url, HttpUserAgent)" if pack == "sentinel-web" else "strcat(ProcessCommandLine, FolderPath)"
    wanted = ",\n  ".join(f'"{n}", "{expected(n)}"' for n in rows(systems))
    use = [(n, condition(q)) for n, q in queries(pack)
           if EVENTS[next(k for k, v in RULE.items() if v == n + ".yml")][0] in systems]
    return (
        f"// Sarab: do the test events arrive in {title}, and do the rules find them?\n"
        "// Every line must say PASS. NOT ARRIVED: this log source is not connected, or has other fields.\n"
        f"let Wanted = datatable(Id:string, Expect:string) [\n  {wanted}\n];\n"
        f'let Events = {table}\n| extend Id = extract("SARAB-TEST-([0-9][0-9])", 1, {text})\n| where isnotempty(Id);\n'
        + kql_hits(use)
        + "Wanted\n| join kind=leftouter (Events | summarize Count = count() by Id) on Id\n"
        '| join kind=leftouter (Hits | summarize Got = strcat_array(make_set(Rule), ", ") by Id) on Id\n'
        '| extend Got = iff(isempty(Got), "none", Got)\n'
        '| project Result = case(isnull(Count), "NOT ARRIVED", Got == Expect, "PASS", "FAIL"), Id, Expect, Got\n'
        "| order by Result asc, Id asc\n")


# --- Splunk

def spl_hits():
    return "".join(f'| appendpipe [ {q.split(chr(10), 1)[1]} | eval Rule="{name}" | fields Id Rule ]\n'
                   for name, q in queries("splunk"))


def spl_offline():
    data = "|".join(";".join((n, expected(n), *(coded(record(n).get(f, "-")) for f in (
        "CommandLine", "Image", "c-uri", "cs-user-agent")))) for n in rows())
    return (f'| makeresults\n| eval raw="{data}"\n| makemv delim="|" raw\n| mvexpand raw\n'
            '| eval part=split(raw, ";"), Id=mvindex(part, 0), Expect=mvindex(part, 1), '
            "CommandLine=urldecode(mvindex(part, 2)), Image=urldecode(mvindex(part, 3)), "
            "url=urldecode(mvindex(part, 4)), http_user_agent=urldecode(mvindex(part, 5))\n"
            "| fields Id Expect CommandLine Image url http_user_agent\n" + spl_hits()
            + "| stats values(Expect) as Expect, values(Rule) as Got by Id\n"
            '| eval Got=coalesce(mvjoin(Got, ", "), "none")\n'
            '| eval Result=if(Got==Expect, "PASS", "FAIL")\n| table Result Id Expect Got\n| sort Result Id\n')


def spl_live():
    wanted = "|".join(f"{n};{expected(n)}" for n in rows())
    return ('index=* earliest=-24h "SARAB-TEST"\n| rex "SARAB-TEST-(?<Id>[0-9][0-9])"\n| where isnotnull(Id)\n'
            "| eval Seen=1\n| fields Id Seen CommandLine Image url http_user_agent\n| fields - _raw _time\n"
            + spl_hits()
            + f'| append [ | makeresults | eval raw="{wanted}" | makemv delim="|" raw | mvexpand raw\n'
            '    | eval Id=mvindex(split(raw, ";"), 0), Expect=mvindex(split(raw, ";"), 1) | fields Id Expect ]\n'
            "| stats values(Expect) as Expect, values(Rule) as Got, max(Seen) as Seen by Id\n"
            '| eval Got=coalesce(mvjoin(Got, ", "), "none")\n'
            '| eval Result=case(isnull(Seen), "NOT ARRIVED", Got==Expect, "PASS", true(), "FAIL")\n'
            "| table Result Id Expect Got\n| sort Result Id\n")


# --- Cortex, QRadar, Elastic: one search that must give exactly these numbers

def numbers(*systems):
    return ", ".join(n for n in rows(systems) if n in RULE)


def cortex_live():
    start = ("config case_sensitive = false\n| preset=xdr_process\n| filter event_type = ENUM.PROCESS and "
             "event_sub_type = ENUM.PROCESS_START\n")
    ours = ('| filter action_process_image_command_line contains "SARAB-TEST" or action_process_image_path contains '
            '"SARAB-TEST"\n')
    show = "| fields _time, agent_hostname, action_process_image_path, action_process_image_command_line\n"
    parts = [re.search(r"\((agent_os_type = .*)\)$", q)[1] for _, q in queries("cortex")]
    return (f"// 1. Did the events arrive? You must see {', '.join(rows(('windows',)))}, and from Linux "
            f"{', '.join(rows(('linux',)))}.\n" + start + ours + show
            + f"\n// 2. Do the rules find them? PASS: exactly {numbers('windows')}, and from Linux {numbers('linux')}. "
            "FAIL: one is missing, or a 9x is there.\n" + start + ours
            + "| filter " + "\n    or ".join(f"({p})" for p in parts) + "\n" + show)


def qradar_live():
    show = ("SELECT DATEFORMAT(starttime, 'YYYY-MM-dd HH:mm') AS \"Time\", Command, \"Process Path\", URL, "
            '"User Agent"\nFROM events')
    ours = ("(Command ILIKE '%SARAB-TEST%' OR \"Process Path\" ILIKE '%SARAB-TEST%' OR URL ILIKE '%SARAB-TEST%' "
            "OR \"User Agent\" ILIKE '%SARAB-TEST%')")
    parts = [q.split(" WHERE ", 1)[1] for _, q in queries("qradar")]
    return (f"-- 1. Did the events arrive, with these fields? You must see {', '.join(rows())}.\n"
            f"{show}\nWHERE {ours}\nLAST 24 HOURS\n\n"
            f"-- 2. Do the rules find them? PASS: exactly {numbers('windows', 'linux', 'web')}. "
            "FAIL: one is missing, or a 9x is there.\n"
            f"{show}\nWHERE {ours} AND (\n  " + "\n  OR ".join(f"({p})" for p in parts) + "\n)\nLAST 24 HOURS\n")


def elastic_live():
    parts = [re.sub(r"^any where (\S+)", r"?\1", q) for _, q in queries("elastic-eql")]
    names = ("process.command_line", "process.executable", "url.original", "user_agent.original")
    ours = " or ".join(f'?{n} : "*SARAB-TEST*"' for n in names)
    # hidden characters as codes, so none gets lost when somebody copies the search
    rules = re.sub(r"[^\n\x20-\x7e]", lambda m: f"\\u{{{ord(m[0]):04X}}}", "\n  or ".join(parts))
    return (f"// PASS: exactly {numbers('windows', 'linux', 'web')}. FAIL: one is missing, or a 9x is there.\n"
            f"any where ({ours}) and (\n  {rules}\n)\n")


# --- the events

def windows_script():
    commands = [n for n in rows(("windows",)) if EVENTS[n][1] == "command"]
    programs = [n for n in rows(("windows",)) if EVENTS[n][1] == "program"]

    def listed(texts):
        return "@(\n" + ",\n".join(f'    "{quote(t, safe=" /:._-=")}"' for t in texts) + "\n)"
    count = len(commands) + len(programs)
    return f"""# Makes {count} harmless test events for Sarab's rules on a Windows test computer. All end at once.
# "cmd /c rem ..." does nothing with the text after rem. The other programs are copies of Windows' own hostname.exe with
# deceptive names, in a new folder that is deleted at the end.
# Tell your team first: these are meant to look like an attack, so your protection may raise alarms or block them.
$ErrorActionPreference = "Stop"
$commands = {listed(f"SARAB-TEST-{n} {EVENTS[n][2]}" for n in commands)}
$programs = {listed(f"SARAB-TEST-{n}{EVENTS[n][2]}" for n in programs)}
foreach ($coded in $commands) {{
    $text = [uri]::UnescapeDataString($coded)
    Start-Process "$env:SystemRoot\\System32\\cmd.exe" -ArgumentList "/d /c rem $text" -WindowStyle Hidden -Wait
}}
$folder = Join-Path ([IO.Path]::GetTempPath()) ("sarab-test-" + [guid]::NewGuid())
New-Item -ItemType Directory $folder | Out-Null
try {{
    foreach ($coded in $programs) {{
        $file = Join-Path $folder ([uri]::UnescapeDataString($coded))
        Copy-Item -LiteralPath "$env:SystemRoot\\System32\\hostname.exe" -Destination $file
        Start-Process -FilePath $file -WindowStyle Hidden -Wait
    }}
}} finally {{
    Remove-Item -LiteralPath $folder -Recurse -Force
}}
Write-Output "Done: {count} test events. Wait until your SIEM has them."
"""


def linux_script():
    def octal(text):
        return "".join(f"\\{b:03o}" if b < 0x20 or b > 0x7E or b in b"\\%'" else chr(b) for b in text.encode())
    lines = [f"/usr/bin/env true \"$(printf '{octal(record(n)['CommandLine'].removeprefix('true '))}')\""
             for n in rows(("linux",))]
    web = []
    for n in rows(("web",)):
        event = record(n)
        agent = octal(event["cs-user-agent"])
        web.append(f"    curl -s -o /dev/null -A \"$(printf '{agent}')\" \"$1{event['c-uri']}\"")
    return ("#!/bin/sh\n"
            "# Makes harmless test events for Sarab's rules on a Linux test computer. \"true\" does nothing.\n"
            "# With the address of your own web server it also asks for 3 pages that do not exist, for the web rules:\n"
            "#   sh linux-events.sh http://your-test-server\n"
            "set -u\n" + "\n".join(lines) + "\nif [ -n \"${1:-}\" ]; then\n" + "\n".join(web)
            + "\nfi\necho \"Done. Wait until your SIEM has the events.\"\n")


def sample_log():
    return "".join(json.dumps({"UtcTime": "2026-12-31 08:00:00", "Computer": "SARAB-TEST", "SarabTest": n,
                               "SarabExpect": expected(n), **record(n)}) + "\n" for n in rows())


def files():
    return {
        "events.jsonl": sample_log(), "windows-events.ps1": windows_script(), "linux-events.sh": linux_script(),
        "microsoft-offline.kql": kql_offline(), **{f"{kind}-live.kql": kql_live(kind) for kind in LIVE},
        "splunk-offline.spl": spl_offline(), "splunk-live.spl": spl_live(), "cortex-live.xql": cortex_live(),
        "qradar-live.aql": qradar_live(), "elastic-live.eql": elastic_live()}


def main():
    made, different = files(), []
    for name, text in made.items():
        path = OUT / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            different.append(name)
            if "--check" not in sys.argv:
                OUT.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(made)} files, {len(different)} {'are not up to date' if '--check' in sys.argv else 'written'}")
    return 1 if different and "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
