"""
A settings file for teams: default options for each command, and the team's own checks.

    [scan]
    fail-on = "high"
    format = "sarif"
    allow = "sarab-allow.toml"

    [code]
    exclude = ["tests/fixtures/*", "*.min.js"]

    [[check]]
    id = "tor-address"
    severity = "medium"
    title = "Tor hidden service address"
    why = "Traffic to .onion addresses goes through Tor and is hard to trace."
    pattern = '[a-z2-7]{56}\\.onion\\b'
    todo = "Find which machine made the request and why it uses Tor."
    technique = "T1090.003"
    technique-name = "Proxy: Multi-hop Proxy"

Sarab reads a settings file only when it is named with --config. Options typed on the command line win.
A team's checks are regular expressions run on every value, so keep them simple: a pattern such as
(a+)+ can make a scan very slow on a crafted line.
"""
import codecs
import re
import tomllib
from dataclasses import dataclass, field

from .advice import ADVICE, Advice
from .checks import BY_ID, SEVERITIES, Check, register

OPTIONS = {
    "scan": {"format": str, "out": str, "fail-on": str, "allow": str, "limit": int, "encoding": str, "jobs": int},
    "code": {"format": str, "out": str, "fail-on": str, "allow": str, "exclude": list,
             "since": str},
    "watch": {"format": str, "syslog": str, "webhook": str, "encoding": str,
              "allow-private": bool},
}
LEAST = {"limit": 1, "jobs": 0}
CHECK_KEYS = {"id", "severity", "title", "why", "title-ar", "why-ar", "pattern", "unless", "needs",
              "ignore-case", "todo", "todo-ar", "technique", "technique-name", "url"}
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_TECHNIQUE = re.compile(r"^(T\d{4}(\.\d{3})?|AML\.T\d{4})$")
_TEAM = set()                                   # ids of team checks already added in this process


class ConfigError(Exception):
    """The settings file is wrong. The message says where."""


@dataclass
class Config:
    options: dict = field(default_factory=dict)        # {"scan": {"fail_on": "high"}, ...}
    checks: list = field(default_factory=list)
    advice: dict = field(default_factory=dict)

    def apply(self):
        """Makes the team's checks part of every scan in this process."""
        install(self.checks, self.advice)


def install(checks, advice):
    for c in checks:
        ADVICE.setdefault(c.id, advice[c.id])
        _TEAM.add(c.id)
    register(checks)


def _check(entry, where):
    unknown = set(entry) - CHECK_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown key {', '.join(sorted(unknown))}")
    for key in ("id", "severity", "title", "why", "pattern", "todo"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            raise ConfigError(f"{where}: {key} is needed")
    cid = entry["id"]
    if not _ID.match(cid):
        raise ConfigError(f"{where}: id must be lowercase letters, digits and dashes, like tor-address")
    if cid in BY_ID and cid not in _TEAM:
        raise ConfigError(f"{where}: {cid} is already one of Sarab's checks; choose another id")
    if entry["severity"] not in SEVERITIES:
        raise ConfigError(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
    flags = re.I if entry.get("ignore-case") else 0
    for key in ("pattern", "unless", "needs"):
        if key in entry:
            if not isinstance(entry[key], str) or len(entry[key]) > 2000:
                raise ConfigError(f"{where}: {key} must be text of at most 2000 characters")
            try:
                re.compile(entry[key], flags)
            except re.error as e:
                raise ConfigError(f"{where}: {key} is not a valid regular expression: {e}") from e
    technique = entry.get("technique", "")
    if technique and not _TECHNIQUE.match(technique):
        raise ConfigError(f"{where}: technique must look like T1090 or T1090.003")
    url = entry.get("url") or (f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"
                               if technique.startswith("T") else "")
    check = Check(cid, entry["severity"], entry["title"], entry["why"], entry.get("title-ar", entry["title"]),
                  entry.get("why-ar", entry["why"]), entry["pattern"], entry.get("unless", ""),
                  entry.get("needs", ""), flags, plain=True)
    advice = Advice(technique or "custom", entry.get("technique-name", "Your team's own check"), url,
                    entry["todo"], entry.get("todo-ar", entry["todo"]))
    return check, advice


def load(path):
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"Could not open the settings file {path}: {e}") from e
    except ValueError as e:                             # not TOML, or not UTF-8
        raise ConfigError(f"The settings file {path} is not valid TOML: {e}") from e
    unknown = set(data) - set(OPTIONS) - {"check"}
    if unknown:
        raise ConfigError(f"{path}: unknown section {', '.join(sorted(unknown))}. "
                          "Use [scan], [code], [watch] or [[check]]")
    config = Config()
    for command, allowed in OPTIONS.items():
        section = data.get(command, {})
        if not isinstance(section, dict):
            raise ConfigError(f"{path}: [{command}] must be a section")
        for key, value in section.items():
            if key not in allowed:
                raise ConfigError(f"{path}, [{command}]: unknown option {key}. Use: {', '.join(allowed)}")
            if not isinstance(value, allowed[key]) or isinstance(value, bool) != (allowed[key] is bool):
                raise ConfigError(f"{path}, [{command}]: {key} must be {allowed[key].__name__}")
            if key in LEAST and value < LEAST[key]:
                raise ConfigError(f"{path}, [{command}]: {key} must be at least {LEAST[key]}")
            if key == "encoding":
                try:
                    codecs.lookup(value)
                except (LookupError, ValueError) as e:
                    raise ConfigError(f"{path}, [{command}]: {e}") from e
            if isinstance(value, list) and not all(isinstance(v, str) for v in value):
                raise ConfigError(f"{path}, [{command}]: {key} must be a list of texts")
        config.options[command] = {key.replace("-", "_"): value for key, value in section.items()}
    seen = set()
    entries = data.get("check", [])
    if not isinstance(entries, list):
        raise ConfigError(f"{path}: write each check under its own [[check]] line")
    for n, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ConfigError(f"{path}: each [[check]] must be a table")
        check, advice = _check(entry, f"{path}, check {n}")
        if check.id in seen:
            raise ConfigError(f"{path}, check {n}: the id {check.id} is used twice")
        seen.add(check.id)
        config.checks.append(check)
        config.advice[check.id] = advice
    return config
