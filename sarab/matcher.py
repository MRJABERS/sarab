"""
Runs Sigma rules against events held in memory. pySigma reads the rules; this decides if they match.

A rule that uses something not supported here raises Unsupported, so it is counted and reported
instead of being quietly treated as "no match".
"""
import ipaddress
import re
from functools import lru_cache
from pathlib import Path

import yaml
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR,
                              ConditionValueExpression)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import (SigmaBool, SigmaCasedString, SigmaCIDRExpression, SigmaExists, SigmaExpansion,
                         SigmaFieldReference, SigmaNull, SigmaNumber, SigmaRegularExpression,
                         SigmaRegularExpressionFlag, SigmaString, SpecialChars)

YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)     # the C version is several times faster
FLAGS = {SigmaRegularExpressionFlag.IGNORECASE: re.I, SigmaRegularExpressionFlag.MULTILINE: re.M,
         SigmaRegularExpressionFlag.DOTALL: re.S}


class Unsupported(Exception):
    pass


@lru_cache(maxsize=None)
def _compile(pattern, flags):
    return re.compile(pattern, flags)


def _wildcards(value):
    out = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(part, str):
            out.append(re.escape(part))
        else:
            raise Unsupported(f"placeholder {part}")
    return "".join(out)


def _value_matches(value, actual, event):
    if isinstance(value, SigmaExpansion):               # one value written several ways: any may match
        return any([_value_matches(v, actual, event) for v in value.values])
    if isinstance(value, SigmaExists):
        return bool(value) == (actual is not None)
    if isinstance(value, SigmaNull):
        return actual is None
    if actual is None:
        return False
    text = str(actual)
    if isinstance(value, SigmaString):                  # Sigma ignores upper/lower case unless told not to
        flags = re.S if isinstance(value, SigmaCasedString) else re.S | re.I
        return _compile(_wildcards(value), flags).fullmatch(text) is not None
    if isinstance(value, SigmaNumber):
        return text == str(value.number)
    if isinstance(value, SigmaBool):
        return text.lower() == str(value.boolean).lower()
    if isinstance(value, SigmaRegularExpression):
        flags = 0
        for f in value.flags:
            flags |= FLAGS[f]
        try:
            return _compile(str(value.regexp), flags).search(text) is not None
        except re.error as e:
            raise Unsupported(f"regular expression: {e}") from e
    if isinstance(value, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(text) in ipaddress.ip_network(value.cidr, strict=False)
        except ValueError:
            return False
    if isinstance(value, SigmaFieldReference):
        other = event.get(value.field)
        if other is None:
            return False
        a, b = text.lower(), str(other).lower()
        if value.starts_with and value.ends_with:
            return b in a
        return a.startswith(b) if value.starts_with else a.endswith(b) if value.ends_with else a == b
    raise Unsupported(type(value).__name__)


def _evaluate(node, event):
    # every branch is looked at, so an unsupported part is never skipped over by luck
    if isinstance(node, ConditionAND):
        return all([_evaluate(a, event) for a in node.args])
    if isinstance(node, ConditionOR):
        return any([_evaluate(a, event) for a in node.args])
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _value_matches(node.value, event.get(node.field), event)
    if isinstance(node, ConditionValueExpression):      # keywords: search every field
        if not isinstance(node.value, SigmaString):
            raise Unsupported("keyword that is not text")
        pattern = _compile(_wildcards(node.value), re.S | re.I)
        return any(pattern.search(str(v)) for v in event.values())
    raise Unsupported(type(node).__name__)


class Rule:
    def __init__(self, sigma, path):
        self.id, self.title, self.path = str(sigma.id), sigma.title, Path(path)
        self.category, self.product = sigma.logsource.category, sigma.logsource.product
        self.level = str(sigma.level or "").lower()
        self.trees = [c.parsed for c in sigma.detection.parsed_condition]

    def matches(self, event):
        return any([_evaluate(t, event) for t in self.trees])


CATEGORIES = ("process_creation", "file_event", "webserver", "proxy")
PRODUCTS = (None, "windows", "linux")


def load_rules(folder, categories=CATEGORIES, products=PRODUCTS):
    """Returns (rules, problems). Problems are files that could not be read as rules."""
    rules, problems = [], []
    for path in sorted(Path(folder).rglob("*.yml")):
        try:
            for doc in yaml.load_all(path.read_text(encoding="utf-8"), YAML_LOADER):
                source = doc.get("logsource") if isinstance(doc, dict) else None
                if source and source.get("category") in categories and source.get("product") in products:
                    rules.append(Rule(SigmaRule.from_dict(doc), path))
        except (SigmaError, yaml.YAMLError) as e:
            problems.append((path, str(e)))
    return rules, problems


def hits(rules, event):
    """Returns (matching rules, rules that could not be checked) for one event."""
    found, skipped = [], []
    for r in rules:
        if r.category != event["category"] or r.product not in (None, event["product"]):
            continue
        try:
            if r.matches(event):
                found.append(r)
        except Unsupported:
            skipped.append(r)
    return found, skipped
