"""
Builds Sarab's ready-made rule packs: its 14 Sigma rules converted for each SIEM with pySigma.
The converters need different pySigma versions, so each runs in its own environment:

    pip install pysigma==2.5.0 pysigma-backend-splunk==3.3.0 pysigma-backend-elasticsearch==2.3.0
    python tools/build_rule_packs.py splunk elastic-eql elastic-lucene

    pip install pysigma==1.5.1 pysigma-backend-kusto==1.0.1
    python tools/build_rule_packs.py defender sentinel-web

    pip install pysigma==1.5.1 pysigma-backend-cortexxdr==0.1.6
    python tools/build_rule_packs.py cortex

    pip install pysigma==0.11.23 pysigma-backend-qradar-aql==0.3.2
    python tools/build_rule_packs.py qradar

Each pack is written to sarab/packs/<target>.json. `sarab rules --to <target>` prints it.
With --check nothing is written: it stops with an error if a pack is not what the rules and the converter give now.
GitHub runs that on every change, and tools/check_packs.py runs every pattern in the regex engine of each product.
"""
import hashlib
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


def fingerprint(text):
    """Of a rule, kept in the pack, so a test can see that the rule changed and the pack did not."""
    return hashlib.sha256(text.replace("\r\n", "\n").encode()).hexdigest()


def visible(query, slash="\\"):
    """The query with every hidden or non-English character as a code, for the products whose patterns have
    codes. A hidden character can get lost when someone copies a query, and then the rule finds nothing."""
    return re.sub(r"[^\n\x20-\x7e]", lambda m: f"{slash}x{{{ord(m[0]):04X}}}", query)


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

    class Backend(SplunkBackend):
        def convert(self, collection):
            """The converter starts from *, every event there is. Only events with the field can match."""
            query = super().convert(collection)[0]
            field = re.match(r"\*\n\| regex ([\w.-]+)=", query)[1]
            return [visible(f"{field}=*" + query[1:], "\\\\")]
    return Backend(splunk_windows_pipeline() + cim), "pysigma-backend-splunk"


def elastic(backend):
    from sigma.backends import elasticsearch
    from sigma.pipelines.elasticsearch import ecs_windows
    ecs = mapping("ECS for Linux and web",
                  linux={"CommandLine": "process.command_line", "Image": "process.executable"},
                  web={"cs-user-agent": "user_agent.original", "c-uri": "url.original"},
                  proxy={"c-uri": "url.original", "c-useragent": "user_agent.original"})
    return getattr(elasticsearch, backend)(ecs_windows() + ecs), "pysigma-backend-elasticsearch"


def kusto(pipeline):
    from sigma.backends.kusto import KustoBackend

    class Backend(KustoBackend):
        def convert(self, collection):
            """_Im_WebSession() comes with every Sentinel workspace; imWebSession has to be installed."""
            query = visible(super().convert(collection)[0], "\\\\")
            return [re.sub(r"^imWebSession\b", "_Im_WebSession()", query)]
    return Backend(pipeline), "pysigma-backend-kusto"


def defender():
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    return kusto(microsoft_xdr_pipeline())


def sentinel_web():
    from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
    asim = mapping("ASIM web names", web={"cs-user-agent": "HttpUserAgent", "c-uri": "Url"},
                   proxy={"c-uri": "Url", "c-useragent": "HttpUserAgent"})
    return kusto(asim + sentinel_asim_pipeline())


def qradar():
    from sigma.backends.QRadarAQL import QRadarAQLBackend
    from sigma.pipelines.QRadarAQL import QRadarAQL, QRadarAQL_fields_pipeline
    from sigma.types import SigmaRegularExpression

    class ExceptPatterns(QRadarAQL.UnstructuredFieldsTransformation):
        """The converter reads the pattern of some fields, such as URL, a second time and then refuses it."""
        def apply_detection_item(self, detection_item):
            if any(isinstance(v, SigmaRegularExpression) for v in detection_item.value):
                return None                             # leave it as it is
            return super().apply_detection_item(detection_item)

    def whole(m):
        """IBM does not say whether MATCHES looks for a pattern anywhere or wants it to fit the whole text. With .* on
        both sides the answer is the same."""
        pattern = f"(?i:{m[1][4:]})" if m[1].startswith("(?i)") else f"(?:{m[1]})"
        return f"MATCHES '^(?s:.*){pattern}(?s:.*)$'"

    class Backend(QRadarAQLBackend):
        def convert(self, collection):
            return [re.sub(r"MATCHES '((?:[^']|'')*)'", whole, visible(super().convert(collection)[0]))]

    pipeline = QRadarAQL_fields_pipeline()
    for item in pipeline.items:
        if type(item.transformation) is QRadarAQL.UnstructuredFieldsTransformation:
            item.transformation = ExceptPatterns()
    return Backend(pipeline), "pySigma-backend-QRadar-AQL"


def cortex():
    from sigma.backends.cortexxdr import CortexXDRBackend

    class Backend(CortexXDRBackend):
        def convert(self, collection):
            """The converter leaves " inside a pattern as it is, which would end the text early."""
            head, pattern, tail = re.fullmatch(r'(.*? ~= ")(.*)("\))', super().convert(collection)[0], re.S).groups()
            return [visible(head + pattern.replace('"', r"\x22") + tail)]
    return Backend(), "pysigma-backend-cortexxdr"


TARGETS = {
    "splunk": (splunk, "Splunk SPL", "Windows rules use Sysmon field names; web rules use CIM (http_user_agent, url)."),
    "elastic-eql": (lambda: elastic("EqlBackend"), "Elastic EQL",
                    "ECS fields, as written by Elastic Defend and Elastic Agent."),
    "elastic-lucene": (lambda: elastic("LuceneBackend"), "Elastic Lucene (Kibana search)", "ECS fields."),
    "defender": (defender, "Microsoft Defender XDR and Sentinel KQL",
                 "Advanced hunting tables (DeviceProcessEvents). "
                 "Sentinel has them through the Defender XDR connector."),
    "sentinel-web": (sentinel_web, "Microsoft Sentinel KQL, web logs (ASIM)",
                     "ASIM's own _Im_WebSession() parser. Only the web rules."),
    "cortex": (cortex, "Palo Alto Cortex XDR and XSIAM XQL", "Process events of the Cortex agent (xdr_process)."),
    "qradar": (qradar, "IBM QRadar AQL", "QRadar's default field names and log source types. "
               "Without START or LAST, AQL reads only the last 5 minutes."),
}
SKIP = {"sentinel-web": lambda rule: rule["logsource"].get("category") not in ("webserver", "proxy")}


def build(target, check=False):
    """Writes the pack. With check: writes nothing, and returns False if the pack in sarab/packs is different."""
    make, title, fields = TARGETS[target]
    rules = []
    for path in sorted(RULES.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        meta = yaml.safe_load(text)
        if SKIP.get(target, lambda _: False)(meta):
            continue
        entry = {"file": path.name, "title": meta["title"], "id": meta["id"], "level": meta["level"],
                 "rule_sha256": fingerprint(text)}
        backend, package = make()
        try:
            entry["query"] = backend.convert(SigmaCollection.from_yaml(text))[0]
        except Exception as error:                      # kept in the pack, so users see why
            entry["error"] = f"{type(error).__name__}: {str(error).splitlines()[0][:200]}"
        rules.append(entry)
    pack = {"target": target, "title": title, "fields": fields, "built": date.today().isoformat(),
            "converter": f"{package} {version(package)}, pySigma {version('pysigma')}", "rules": rules}
    path = PACKS / f"{target}.json"
    before = path.read_text(encoding="utf-8") if path.exists() else "{}"
    old = json.loads(before)
    same = before == json.dumps({**pack, "built": old.get("built")}, indent=1) + "\n"
    done = f"{target}: {sum('query' in r for r in rules)} of {len(rules)} rules converted"
    if check:
        print(f"{done}, {'the pack is up to date' if same else 'THE PACK IS DIFFERENT, build it again'}")
        for new, before in zip(rules, old.get("rules", []), strict=False):
            if new != before:
                print(f"  now:    {ascii(new)}\n  before: {ascii(before)}")
        return same
    if not same:                                        # the same content keeps its date
        PACKS.mkdir(exist_ok=True)
        path.write_text(json.dumps(pack, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{done}, {'nothing changed' if same else 'written'}")
    return True


if __name__ == "__main__":
    names = [a for a in sys.argv[1:] if a != "--check"]
    if not names or set(names) - set(TARGETS):
        sys.exit(f"Name one or more targets: {', '.join(TARGETS)}")
    results = [build(name, "--check" in sys.argv) for name in names]
    sys.exit(not all(results))
