"""
The parts of the Elastic lab that need no Elasticsearch: Sarab's Sigma rules converted to
Elastic's EQL with pySigma, and the types of the empty fields added for Elastic's rules.
"""
from pathlib import Path

from sigma.backends.elasticsearch import EqlBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

RULES = Path(__file__).resolve().parent.parent.parent / "sarab" / "rules"

# ecs_windows() only knows Windows logs. These are the ECS names for the other two kinds.
OTHERS = ProcessingPipeline(name="Sarab's Linux and web fields in ECS", priority=20, items=[
    ProcessingItem(FieldMappingTransformation({"CommandLine": "process.command_line", "Image": "process.executable"}),
                   rule_conditions=[LogsourceCondition(product="linux")]),
    ProcessingItem(FieldMappingTransformation({"cs-user-agent": "user_agent.original", "cs-uri-query": "url.original",
                                               "c-uri": "url.original", "c-useragent": "user_agent.original"}),
                   rule_conditions=[LogsourceCondition(category="webserver")]),
    ProcessingItem(FieldMappingTransformation({"c-uri": "url.original", "c-useragent": "user_agent.original"}),
                   rule_conditions=[LogsourceCondition(category="proxy")]),
])


def convert(path):
    """(query, None) or (None, why it could not be converted)."""
    rules = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    try:
        return EqlBackend(ecs_windows() + OTHERS).convert(rules)[0], None
    except Exception as error:                         # pySigma names the regex part it cannot write
        return None, f"{type(error).__name__}: {error}"


def field_type(name):
    """Rules compare some fields as IP addresses or numbers, so empty fields need the right type."""
    last = name.rsplit(".", 1)[-1]
    if last == "ip" or name.endswith("_ip"):
        return "ip"
    if last in ("pid", "port", "bytes", "packets", "size", "args_count", "code", "status_code", "uptime") \
            or last.endswith("_count"):
        return "long"
    return "keyword"
