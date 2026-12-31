"""
Builds the ready-to-import SIEM packages in integrations/ from Sarab's rule packs.

    python tools/build_integrations.py

  sentinel/azuredeploy.json          an Azure template: one scheduled analytics rule per Sarab rule
  cortex/correlation-rules.json      correlation rules for Cortex XSIAM and Cortex XDR
  cortex/sarab-findings-rules.json   alerts from what `sarab watch --syslog` sends
  elastic/sarab-rules.ndjson         detection rules for Kibana, switched off until you switch them on
  splunk/sarab_rules/default/        a Splunk app with one saved search per rule, also switched off
  defender/all-rules.kql             all rules in one query, for one custom detection

Hidden characters in the patterns are written as codes such as \\x{202E}, so people can see what they paste.
"""
import json
import re
import sys
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sarab import packs  # noqa: E402

OUT = ROOT / "integrations"
LINK = "https://github.com/MRJABERS/sarab"
TECHNIQUES = {"T1027": "Obfuscated Files or Information", "T1036": "Masquerading",
              "T1036.002": "Masquerading: Right-to-Left Override", "T1036.007": "Masquerading: Double File Extension",
              "T1059.001": "Command and Scripting Interpreter: PowerShell", "T1564": "Hide Artifacts"}
PARENT = {"T1059": "Command and Scripting Interpreter"}                      # of a part that has no rule of its own
SENTINEL_TACTIC = {"T1059.001": "Execution"}                                 # the others are Defense Evasion
CORTEX_TACTIC = {"DefenseEvasion": "TA0005 - Defense Evasion", "Execution": "TA0002 - Execution"}


def visible(query, slash="\\"):
    """The query with every control character and character outside ASCII written as a code that RE2 reads."""
    return re.sub(r"[^\n\x20-\x7e]", lambda m: f"{slash}x{{{ord(m[0]):04X}}}", query)


def rules():
    """{file name: (title, description, level, techniques)} of Sarab's Sigma rules."""
    found = {}
    for path in sorted((ROOT / "sarab" / "rules").glob("*.yml")):
        meta = yaml.safe_load(path.read_text(encoding="utf-8"))
        tags = [t.removeprefix("attack.").upper() for t in meta.get("tags", [])]
        found[path.name] = (meta["title"], " ".join(meta["description"].split()), meta["level"],
                            [t for t in tags if t in TECHNIQUES])
    return found


def stable_id(*names):
    """The same id on every build, so importing a new version updates the rules instead of doubling them."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "/".join((LINK, *names))))


# --- Microsoft Sentinel

TABLES = {
    "defender": {"rename": {}, "table": "DeviceProcessEvents",
                 "entities": [("Host", "HostName", "DeviceName"), ("Account", "Name", "AccountName"),
                              ("Process", "CommandLine", "ProcessCommandLine")],
                 "details": {"Folder": "FolderPath"}},
    "security": {"rename": {"ProcessCommandLine": "CommandLine", "FolderPath": "NewProcessName"},
                 "table": "SecurityEvent\n| where EventID == 4688",
                 "entities": [("Host", "HostName", "Computer"), ("Account", "Name", "SubjectUserName"),
                              ("Process", "CommandLine", "CommandLine")],
                 "details": {"Program": "NewProcessName"}},
    "web": {"rename": {}, "table": "_Im_WebSession()",
            "entities": [("IP", "Address", "SrcIpAddr"), ("URL", "Url", "Url")],
            "details": {"UserAgent": "HttpUserAgent"}},
}


def kql(query, kind):
    table = TABLES[kind]
    condition = query.split("\n", 1)[1]
    for old, new in table["rename"].items():
        condition = re.sub(rf"\b{old}\b", new, condition)
    return table["table"] + "\n" + visible(condition, "\\\\")


def sentinel_rule(name, kind, title, description, level, techniques, query, condition, entities, details, **more):
    tactics = sorted({SENTINEL_TACTIC.get(t, "DefenseEvasion") for t in techniques})
    return {
        "condition": condition,
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules", "apiVersion": "2023-02-01",
        "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/{stable_id('sentinel', kind, name)}')]",
        "kind": "Scheduled",
        "properties": {
            "displayName": f"Sarab: {title}", "description": f"{description}\n\n{LINK}",
            "severity": level.capitalize(), "enabled": True, "query": query,
            "queryFrequency": "PT1H", "queryPeriod": "PT1H", "triggerOperator": "GreaterThan", "triggerThreshold": 0,
            "suppressionDuration": "PT5H", "suppressionEnabled": False,
            "tactics": tactics, "techniques": sorted({t.split(".")[0] for t in techniques}),
            "entityMappings": [{"entityType": e, "fieldMappings": [{"identifier": i, "columnName": c}]}
                               for e, i, c in entities],
            "customDetails": details, "eventGroupingSettings": {"aggregationKind": "SingleAlert"}, **more}}


FINDINGS = """CommonSecurityLog
| where DeviceVendor == "MRJABERS" and DeviceProduct == "Sarab" and DeviceEventClassID != "heartbeat"
| extend SarabSeverity = case(LogSeverity == "8", "High", LogSeverity == "5", "Medium", "Low"),
         Technique = DeviceCustomString3, WhatToDo = DeviceCustomString4, LogFile = FileName"""


def sentinel():
    meta, resources = rules(), []
    for pack, kinds in (("defender", ("defender", "security")), ("sentinel-web", ("web",))):
        for rule in packs.load(pack)["rules"]:
            title, description, level, techniques = meta[rule["file"]]
            linux = "linux" in (ROOT / "sarab/rules" / rule["file"]).read_text(encoding="utf-8").split("detection:")[0]
            for kind in kinds:
                if "query" not in rule or (kind == "security" and linux):
                    continue                            # Windows security events have no Linux commands
                condition = ("[parameters('includeWebRules')]" if kind == "web" else
                             f"[equals(parameters('processEvents'), '{kind}')]")
                t = TABLES[kind]
                resources.append(sentinel_rule(rule["file"], kind, title, description, level, techniques,
                                               kql(rule["query"], kind), condition, t["entities"], t["details"]))
    resources.append(sentinel_rule(
        "findings", "findings", "misleading text found by the scanner",
        "Sarab's scanner found text that does not mean what it shows. Send its findings with: "
        "sarab watch FILE --syslog YOUR-CEF-FORWARDER:514", "medium", ["T1036"], FINDINGS,
        "[parameters('includeScannerFindings')]",
        [("Host", "HostName", "Computer")],
        {"Technique": "Technique", "WhatToDo": "WhatToDo", "LogFile": "LogFile"},
        alertDetailsOverride={"alertDisplayNameFormat": "Sarab: {{Activity}}", "alertDescriptionFormat": "{{Message}}",
                              "alertSeverityColumnName": "SarabSeverity"}))
    resources[-1]["properties"]["eventGroupingSettings"]["aggregationKind"] = "AlertPerResult"
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "metadata": {"description": "Sarab's detection rules for Microsoft Sentinel. " + LINK},
        "parameters": {
            "workspace": {"type": "string", "metadata": {
                "description": "Name of the Log Analytics workspace that has Microsoft Sentinel"}},
            "processEvents": {"type": "string", "defaultValue": "defender",
                              "allowedValues": ["defender", "security", "none"], "metadata": {
                "description": "Where your process events are. defender: DeviceProcessEvents, from the Defender XDR "
                               "connector. security: SecurityEvent 4688, with command lines switched on."}},
            "includeWebRules": {"type": "bool", "defaultValue": False, "metadata": {
                "description": "Rules for web logs, through Sentinel's built-in _Im_WebSession parser"}},
            "includeScannerFindings": {"type": "bool", "defaultValue": False, "metadata": {
                "description": "Alerts for findings sent by sarab watch --syslog (needs the CEF connector)"}}},
        "resources": resources}


# --- Palo Alto Cortex

def cortex_rule(name, title, description, level, techniques, query):
    tactics = {}
    for t in techniques:
        tactics.setdefault(CORTEX_TACTIC[SENTINEL_TACTIC.get(t, "DefenseEvasion")], []).append(
            f"{t} - {TECHNIQUES[t]}")
    return {
        "name": f"Sarab: {title}", "description": f"{description} {LINK}",
        "severity": {"high": "SEV_040_HIGH", "medium": "SEV_030_MEDIUM", "low": "SEV_020_LOW"}[level],
        "xql_query": query, "is_enabled": True, "dataset": "alerts", "action": "ALERTS",
        "alert_name": f"Sarab: {title}", "alert_category": "EVASION", "alert_description": description,
        "alert_fields": {}, "mapping_strategy": "AUTO",
        "execution_mode": "SCHEDULED", "search_window": "10 minutes", "simple_schedule": "10 minutes",
        "timezone": "UTC", "crontab": "*/10 * * * *",
        "suppression_enabled": False, "suppression_duration": None, "suppression_fields": None,
        "user_defined_severity": None, "user_defined_category": None, "mitre_defs": tactics,
        "investigation_query_link": "", "drilldown_query_timeframe": "ALERT"}


def cortex():
    meta, made = rules(), []
    for rule in packs.load("cortex")["rules"]:
        if "query" in rule:
            query = visible(rule["query"]).replace(" | ", "\n| ", 2)
            made.append(cortex_rule(rule["file"], *meta[rule["file"]], query))
    found = [cortex_rule(level, f"scanner finding, {level}",
                         "Sarab's scanner found text that does not mean what it shows.", level, ["T1036"],
                         f'dataset = mrjabers_sarab_raw\n| filter to_string(cefSeverity) = "{number}"')
             for level, number in (("high", "8"), ("medium", "5"))]
    return made, found


# --- Elastic Security

TACTIC_NAME = {"DefenseEvasion": ("TA0005", "Defense Evasion"), "Execution": ("TA0002", "Execution")}
ELASTIC_INDEX = ["logs-*", "winlogbeat-*", "auditbeat-*", "filebeat-*"]


def elastic_threat(techniques):
    """ATT&CK the way Kibana stores it: tactics, their techniques, and the parts of those."""
    tactics = {}
    for t in techniques:
        main = t.split(".")[0]
        entry = tactics.setdefault(SENTINEL_TACTIC.get(t, "DefenseEvasion"), {}).setdefault(main, [])
        if t != main:
            entry.append({"id": t, "name": TECHNIQUES[t].split(": ")[-1],
                          "reference": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/"})
    return [{"framework": "MITRE ATT&CK",
             "tactic": {"id": TACTIC_NAME[tactic][0], "name": TACTIC_NAME[tactic][1],
                        "reference": f"https://attack.mitre.org/tactics/{TACTIC_NAME[tactic][0]}/"},
             "technique": [{"id": main, "name": PARENT.get(main) or TECHNIQUES[main],
                            "reference": f"https://attack.mitre.org/techniques/{main}/", "subtechnique": parts}
                           for main, parts in found.items()]} for tactic, found in tactics.items()]


def elastic():
    meta, made = rules(), []
    for rule in packs.load("elastic-eql")["rules"]:
        title, description, level, techniques = meta[rule["file"]]
        made.append({
            "rule_id": stable_id("elastic", rule["file"]), "name": f"Sarab: {title}", "description": description,
            "type": "eql", "language": "eql", "query": rule["query"], "index": ELASTIC_INDEX,
            "severity": level, "risk_score": {"high": 73, "medium": 47, "low": 21}[level],
            "interval": "5m", "from": "now-10m", "to": "now", "enabled": False, "max_signals": 100,
            "tags": ["Sarab"], "references": [LINK], "author": ["MRJABERS"], "license": "AGPL-3.0-only",
            "threat": elastic_threat(techniques)})
    return "".join(json.dumps(r) + "\n" for r in made)


# --- Splunk

SPLUNK = "splunk/sarab_rules/default"


def splunk():
    """{file name: text} of a small Splunk app. Deleting its folder removes everything."""
    from sarab import __version__
    meta = rules()
    searches = ["# One search per rule, every 10 minutes. All are off. Switch one on under",
                "# Settings > Searches, reports, and alerts > Edit > Enable."]
    for rule in packs.load("splunk")["rules"]:
        title, description, level, techniques = meta[rule["file"]]
        first, rest = rule["query"].split("\n", 1)
        macro = "sarab_web_index" if first.startswith(("url", "http_user_agent")) else "sarab_process_index"
        searches += ["", f"[Sarab: {title}]", f"description = {description} {' '.join(techniques)}",
                     f"search = `{macro}` {first} {rest}", "disabled = 1", "enableSched = 1",
                     "cron_schedule = */10 * * * *", "dispatch.earliest_time = -11m@m",
                     "dispatch.latest_time = -1m@m", "counttype = number of events", "relation = greater than",
                     "quantity = 0", "alert.track = 1",
                     f"alert.severity = {({'high': 4, 'medium': 3, 'low': 2})[level]}"]
    return {
        "app.conf": f"[install]\nis_configured = 0\n\n[ui]\nis_visible = 0\nlabel = Sarab rules\n\n[launcher]\n"
                    f"author = MRJABERS\ndescription = Finds text that does not mean what it shows. {LINK}\n"
                    f"version = {__version__}\n",
        "macros.conf": "# Where your logs are. Put your own index here, for example: index=sysmon\n"
                       "[sarab_process_index]\ndefinition = index=*\n\n[sarab_web_index]\ndefinition = index=*\n",
        "savedsearches.conf": "\n".join(searches) + "\n"}


# --- Microsoft Defender XDR

def defender():
    """One query with every rule, because each custom detection has to be made by hand."""
    parts = [(rule["file"].removesuffix(".yml"), rule["query"].split("| where ", 1)[1])
             for rule in packs.load("defender")["rules"] if "query" in rule]
    return ("// All of Sarab's rules for process events. Save it as one custom detection: see README.md\n"
            "DeviceProcessEvents\n| where Timestamp > ago(1h)\n| extend SarabRule = case(\n"
            + "".join(f'    {condition}, "{name}",\n' for name, condition in parts)
            + '    "")\n| where SarabRule != ""\n')


def files():
    """{path: text} of everything in integrations/ that is made from the rules."""
    made, found = cortex()
    as_json = {"sentinel/azuredeploy.json": sentinel(), "cortex/correlation-rules.json": made,
               "cortex/sarab-findings-rules.json": found}
    texts = {name: json.dumps(data, indent=2) + "\n" for name, data in as_json.items()}
    texts |= {"elastic/sarab-rules.ndjson": elastic(), "defender/all-rules.kql": defender()}
    texts |= {f"{SPLUNK}/{name}": text for name, text in splunk().items()}
    return {OUT / name: text for name, text in texts.items()}


if __name__ == "__main__":
    for path, text in files().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(path.relative_to(ROOT).as_posix())
