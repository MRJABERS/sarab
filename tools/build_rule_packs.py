"""
Builds Sarab's ready-made rule packs: its 14 Sigma rules converted for each SIEM with pySigma.
The converters need different pySigma versions, so each runs in its own environment:

    pip install "pysigma==2.5.0" pysigma-backend-splunk==3.3.0 pysigma-backend-elasticsearch==2.3.0
    python tools/build_rule_packs.py splunk elastic-eql elastic-lucene

    pip install pysigma-backend-kusto==1.0.1          (pySigma 1.x)
    python tools/build_rule_packs.py defender sentinel-web

    pip install pysigma-backend-cortexxdr==0.1.6      (pySigma 1.x)
    python tools/build_rule_packs.py cortex

    pip install pysigma-backend-qradar-aql==0.3.2     (pySigma 0.11)
    python tools/build_rule_packs.py qradar

Each pack is written to sarab/packs/<target>.json. `sarab rules --to <target>` prints it.
"""
import json
import re
import sys
from datetime import date
from importlib.metadata import version
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "sarab" / "rules"
PACKS = ROOT / "sarab" / "packs"


def mapping(name, windows=None, linux=None, web=None, proxy=None):
    """Field names for Sarab's Linux and web rules, which the SIEM's Windows mapping does not cover."""
    from sigma.processing.conditions import LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    items = []
    for fields, condition in ((windows, {"product": "windows"}), (linux, {"product": "linux"}),
                              (web, {"category": "webserver"}), (proxy, {"category": "proxy"})):
        if fields:
            items.append(ProcessingItem(FieldMappingTransformation(fields),
                                        rule_conditions=[LogsourceCondition(**condition)]))
    return ProcessingPipeline(name=name, priority=20, items=items)


def splunk():
    from sigma.backends.splunk import SplunkBackend
    from sigma.pipelines.splunk import splunk_windows_pipeline
    cim = mapping("Splunk CIM web fields", web={"cs-user-agent": "http_user_agent", "c-uri": "url"},
                  proxy={"c-uri": "url", "c-useragent": "http_user_agent"})
    return SplunkBackend(splunk_windows_pipeline() + cim), "pysigma-backend-splunk"


def elastic(backend):
    from sigma.backends import elasticsearch
    from sigma.pipelines.elasticsearch import ecs_windows
    ecs = mapping("ECS for Linux and web",
                  linux={"CommandLine": "process.command_line", "Image": "process.executable"},
                  web={"cs-user-agent": "user_agent.original", "c-uri": "url.original"},
                  proxy={"c-uri": "url.original", "c-useragent": "user_agent.original"})
    return getattr(elasticsearch, backend)(ecs_windows() + ecs), "pysigma-backend-elasticsearch"


def defender():
    from sigma.backends.kusto import KustoBackend
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    return KustoBackend(microsoft_xdr_pipeline()), "pysigma-backend-kusto"


def sentinel_web():
    from sigma.backends.kusto import KustoBackend
    from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
    asim = mapping("ASIM web names", web={"cs-user-agent": "HttpUserAgent", "c-uri": "Url"},
                   proxy={"c-uri": "Url", "c-useragent": "HttpUserAgent"})
    return KustoBackend(asim + sentinel_asim_pipeline()), "pysigma-backend-kusto"


def qradar():
    from sigma.backends.QRadarAQL import QRadarAQLBackend
    from sigma.pipelines.QRadarAQL import QRadarAQL_fields_pipeline
    return QRadarAQLBackend(QRadarAQL_fields_pipeline()), "pySigma-backend-QRadar-AQL"


def cortex():
    from sigma.backends.cortexxdr import CortexXDRBackend

    class Backend(CortexXDRBackend):
        def convert(self, collection):
            """The converter leaves " inside a pattern as it is, which would end the text early."""
            head, pattern, tail = re.fullmatch(r'(.*? ~= ")(.*)("\))', super().convert(collection)[0], re.S).groups()
            return [head + pattern.replace('"', r"\x22") + tail]
    return Backend(), "pysigma-backend-cortexxdr"


TARGETS = {
    "splunk": (splunk, "Splunk SPL", "Windows rules use Sysmon field names; web rules use CIM (http_user_agent, url)."),
    "elastic-eql": (lambda: elastic("EqlBackend"), "Elastic EQL",
                    "ECS fields, as written by Elastic Defend and Elastic Agent."),
    "elastic-lucene": (lambda: elastic("LuceneBackend"), "Elastic Lucene (Kibana search)", "ECS fields."),
    "defender": (defender, "Microsoft Defender XDR and Sentinel KQL",
                 "Advanced hunting tables (DeviceProcessEvents). "
                 "Sentinel has them through the Defender XDR connector."),
    "sentinel-web": (sentinel_web, "Microsoft Sentinel KQL, web logs (ASIM)", "ASIM imWebSession. Only the web rules."),
    "cortex": (cortex, "Palo Alto Cortex XDR and XSIAM XQL", "Process events of the Cortex agent (xdr_process)."),
    "qradar": (qradar, "IBM QRadar AQL", "QRadar's default field names and log source types."),
}
SKIP = {"sentinel-web": lambda rule: rule["logsource"].get("category") not in ("webserver", "proxy")}


def build(target):
    make, title, fields = TARGETS[target]
    rules = []
    for path in sorted(RULES.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        meta = yaml.safe_load(text)
        if SKIP.get(target, lambda _: False)(meta):
            continue
        entry = {"file": path.name, "title": meta["title"], "id": meta["id"], "level": meta["level"]}
        backend, package = make()
        try:
            entry["query"] = backend.convert(SigmaCollection.from_yaml(text))[0]
        except Exception as error:                      # kept in the pack, so users see why
            entry["error"] = f"{type(error).__name__}: {str(error).splitlines()[0][:200]}"
        rules.append(entry)
    pack = {"target": target, "title": title, "fields": fields, "built": date.today().isoformat(),
            "converter": f"{package} {version(package)}, pySigma {version('pysigma')}", "rules": rules}
    PACKS.mkdir(exist_ok=True)
    (PACKS / f"{target}.json").write_text(json.dumps(pack, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    done = sum("query" in r for r in rules)
    print(f"{target}: {done} of {len(rules)} rules converted")


if __name__ == "__main__":
    for name in sys.argv[1:] or sys.exit(f"Name one or more targets: {', '.join(TARGETS)}"):
        build(name)
