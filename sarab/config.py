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

A team can start from the settings of the whole company, on the first line of its own file:

    extends = "../company/sarab.toml"           # or a list of files: a later one wins

What the team's file says wins over the company's. Two things are added together instead: `allow` and `exclude`. A check
with the same id replaces the company's. `sarab config sarab.toml` shows the result and where each part came from.

Sarab reads a settings file only when it is named with --config, and never from a web address. Options typed on the
command line win.
A team's checks are regular expressions run on every value, so keep them simple: a pattern such as
(a+)+ can make a scan very slow on a crafted line.
"""
import codecs
import os
import re
import tomllib
from dataclasses import dataclass, field

from .advice import ADVICE, Advice
from .checks import BY_ID, SEVERITIES, Check, register

OPTIONS = {
    "scan": {"format": str, "out": str, "fail-on": str, "allow": (str, list), "limit": int, "encoding": str,
             "jobs": int, "hide-allowed": bool, "min-records": int},
    "code": {"format": str, "out": str, "fail-on": str, "allow": (str, list), "exclude": list, "since": str,
             "hide-allowed": bool},
    "watch": {"format": str, "syslog": str, "webhook": str, "webhook-format": str, "encoding": str, "state": str,
              "allow-private": bool, "heartbeat": int, "status-file": str},
}
ADDED = ("allow", "exclude")                    # a team's values are added to the company's, not put in their place
KINDS = {str: "text in quotes", int: "a whole number", bool: "true or false", list: "a list of texts",
         (str, list): "text in quotes, or a list of texts"}
DEEPEST = 10                                    # files that extend each other
LEAST = {"min-records": 0, "limit": 1, "jobs": 0, "heartbeat": 0}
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
    files: list = field(default_factory=list)          # every settings file that was read, the company's first
    sources: dict = field(default_factory=dict)        # {("scan", "fail_on"): file, ("check", id): file}

    def add(self, other):
        """Puts the settings of another file over these."""
        for command, section in other.options.items():
            mine = self.options.setdefault(command, {})
            for key, value in section.items():
                if key in ADDED:
                    value = list(dict.fromkeys([*mine.get(key, []), *value]))
                mine[key] = value
                before = self.sources.get((command, key))
                here = other.sources[command, key]
                self.sources[command, key] = f"{before}, {here}" if key in ADDED and before else here
        new = {c.id for c in other.checks}
        self.checks = [c for c in self.checks if c.id not in new] + other.checks
        self.advice |= other.advice
        self.sources |= {("check", cid): other.sources["check", cid] for cid in new}
        self.files += [f for f in other.files if f not in self.files]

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


def _near(path, value):
    """A file named in a settings file is looked for beside that file first, then where Sarab was started."""
    beside = os.path.join(os.path.dirname(path), value)
    return beside if os.path.exists(beside) else value


def _bases(data, path):
    """The files named in extends."""
    bases = data.get("extends", [])
    bases = [bases] if isinstance(bases, str) else bases
    if not isinstance(bases, list) or not all(isinstance(b, str) and b.strip() for b in bases):
        raise ConfigError(f"{path}: extends must be {KINDS[str, list]}")
    for base in bases:
        if "://" in base:
            raise ConfigError(f"{path}: extends must be a file, not a web address. Sarab does not download settings")
    return [os.path.join(os.path.dirname(path), base) for base in bases]


def load(path, _above=()):
    """The settings of a file, over those of the files it extends."""
    path = str(path)
    real = os.path.realpath(path)
    if real in _above:
        raise ConfigError(f"{path}: these settings files extend each other in a circle")
    if len(_above) >= DEEPEST:
        raise ConfigError(f"{path}: more than {DEEPEST} settings files extend each other")
    data = _read(path)
    config = Config()
    for base in _bases(data, path):
        try:
            config.add(load(base, (*_above, real)))
        except ConfigError as e:
            raise ConfigError(f"{e}\n(it is named in extends, in {path})") from e
    config.add(_one(data, path))
    return config


def _read(path):
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"Could not open the settings file {path}: {e}") from e
    except ValueError as e:                             # not TOML, or not UTF-8
        raise ConfigError(f"The settings file {path} is not valid TOML: {e}") from e
    unknown = set(data) - set(OPTIONS) - {"check", "extends"}
    if unknown:
        raise ConfigError(f"{path}: unknown section {', '.join(sorted(unknown))}. "
                          "Use extends, [scan], [code], [watch] or [[check]]")
    return data


def _one(data, path):
    """The settings of one file alone."""
    config = Config(files=[path])
    for command, allowed in OPTIONS.items():
        section = data.get(command, {})
        if not isinstance(section, dict):
            raise ConfigError(f"{path}: [{command}] must be a section")
        for key, value in section.items():
            if key == "extends":
                raise ConfigError(f"{path}, [{command}]: write extends at the top of the file, before every [section]")
            if key not in allowed:
                raise ConfigError(f"{path}, [{command}]: unknown option {key}. Use: {', '.join(allowed)}")
            if not isinstance(value, allowed[key]) or isinstance(value, bool) != (allowed[key] is bool):
                raise ConfigError(f"{path}, [{command}]: {key} must be {KINDS[allowed[key]]}")
            if key in LEAST and value < LEAST[key]:
                raise ConfigError(f"{path}, [{command}]: {key} must be at least {LEAST[key]}")
            if key == "heartbeat" and value > 604800:
                raise ConfigError(f"{path}, [{command}]: heartbeat cannot exceed 604800 seconds")
            if key == "status-file" and not value.strip():
                raise ConfigError(f"{path}, [{command}]: status-file must name a file")
            if key == "encoding":
                try:
                    codecs.lookup(value)
                except (LookupError, ValueError) as e:
                    raise ConfigError(f"{path}, [{command}]: {e}") from e
            if isinstance(value, list) and not all(isinstance(v, str) for v in value):
                raise ConfigError(f"{path}, [{command}]: {key} must be a list of texts")
        options = {key.replace("-", "_"): value for key, value in section.items()}
        if "allow" in options:
            files = [options["allow"]] if isinstance(options["allow"], str) else options["allow"]
            options["allow"] = [_near(path, name) for name in files]
        config.options[command] = options
        config.sources |= {(command, key): path for key in options}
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
        config.sources["check", check.id] = path
        config.advice[check.id] = advice
    return config
