"""
sarab doctor: is everything here ready? One line for each part, OK, WARN or FAIL, and what to do.

It works without a network and sends nothing. With --online it also opens a connection to the syslog server and the
webhook of the settings file, and closes it again: no message, no part of a log, no key.
"""
import hashlib
import ipaddress
import os
import platform
import shutil
import socket
import sys
import tempfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from . import __version__, allow, config, disguise, net, packs, resume, virustotal, watch
from .display import reveal
from .matcher import load_rules
from .normal import NORMAL
from .scan import scan
from .tricks import TRICKS

OK, WARN, FAIL = "OK", "WARN", "FAIL"
HERE = Path(__file__).parent
LEAST_SPACE = 200 * 1024 * 1024         # bytes: a big log is kept in a temporary file while it is read
PACKAGES = ("pysigma", "python-bidi", "pyyaml", "evtx")
PROXIES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")


def system():
    yield OK, "Sarab", f"{__version__}, Python {platform.python_version()} on {platform.system()}"
    for name in PACKAGES:
        try:
            yield OK, name, version(name)
        except PackageNotFoundError:
            if getattr(sys, "frozen", False):
                yield OK, name, "inside the app"
            else:
                yield FAIL, name, "not installed. Install Sarab again"
    encoding = (sys.stdout.encoding or "").lower().replace("-", "")
    if encoding == "utf8":
        yield OK, "Output", "can write Arabic"
    else:
        yield WARN, "Output", f"this screen uses {sys.stdout.encoding}, so some characters may show as ?"
    try:
        with tempfile.TemporaryFile() as f:
            f.write(b"x")
        free = shutil.disk_usage(tempfile.gettempdir()).free
        few = free < LEAST_SPACE
        yield (WARN if few else OK, "Temporary files",
               f"{free // 1024 ** 2:,} MB free in {tempfile.gettempdir()}" + (". Big logs need more" if few else ""))
    except OSError as e:
        yield FAIL, "Temporary files", f"cannot write in {tempfile.gettempdir()}: {e.strerror or e}"


def rules():
    """The Sigma rules can be read, and each pack was made from exactly these rules."""
    folder = HERE / "rules"
    here = {p.name: hashlib.sha256(p.read_text(encoding="utf-8").encode()).hexdigest() for p in folder.glob("*.yml")}
    loaded, problems = load_rules(folder)
    if problems or not here or len(loaded) != len(here):
        yield FAIL, "Rules", f"{len(problems)} of {len(here)} cannot be read. Install Sarab again"
    else:
        yield OK, "Rules", f"{len(here)} Sigma rules"
    for target in sorted(set(packs.ENDING) | set(packs.targets())):
        try:
            status, message = _pack_status(target, here)
        except (OSError, KeyError, ValueError, TypeError, RecursionError):
            status, message = FAIL, "missing or invalid. Reinstall Sarab"
        yield status, f"Rule pack {reveal(target)}", message


_WEB_RULES = {"coded_direction_control_in_web_address.yml", "hidden_character_in_user_agent.yml"}


def _pack_status(target, here):
    """Check the inventory as well as the fingerprint of each installed rule."""
    pack = packs.load(target)
    entries = pack["rules"]
    if pack["target"] != target or not isinstance(entries, list) or not entries:
        raise ValueError("invalid pack")
    names = [r["file"] for r in entries]
    if not all(isinstance(name, str) for name in names):
        raise ValueError("invalid rule name")
    expected = _WEB_RULES if target == "sentinel-web" else set(here)
    if len(names) != len(set(names)) or (target in packs.ENDING and set(names) != expected):
        return FAIL, "rule list differs from the installed rules. Reinstall Sarab"
    old = [r["file"] for r in entries if r["file"] not in here or here[r["file"]] != r["rule_sha256"]]
    if old:
        return FAIL, f"not made from the rules here: {', '.join(old)}"
    ready = 0
    for entry in entries:
        if target in ("cortex", "defender") and entry["file"] in _WEB_RULES and "query" not in entry:
            continue
        query = entry["query"]
        if not isinstance(query, str) or not query.strip():
            return FAIL, "empty query. Reinstall Sarab"
        ready += 1
    return OK, f"{ready} queries"


def scanner():
    """The scanner finds Sarab's own tricks and leaves its normal events alone."""
    if len(disguise.table()) < 1000:
        yield FAIL, "Lookalike letters", "the table is damaged. Install Sarab again"
    missed = [t.id for t in TRICKS if not scan([(t.id, t.tricked)]).findings]
    wrong = sum(bool(scan([("normal", e)]).findings) for e in NORMAL)
    if missed or wrong:
        yield FAIL, "Scanner", f"missed {', '.join(missed) or 'nothing'}; {wrong} false alarms"
    else:
        yield OK, "Scanner", f"finds {len(TRICKS)} of {len(TRICKS)} test tricks, no false alarm on normal events"


def settings(path, choices=lambda s: None):
    """The settings file and everything it names. Gives (lines, the settings or None)."""
    try:
        found = config.load(path)
        choices(found)
        found.apply()                                   # an allow file can name one of the team's own checks
    except (config.ConfigError, OSError) as e:
        return [(FAIL, "Settings", str(e))], None
    return [(OK, "Settings", f"{', then '.join(found.files)}; {len(found.checks)} checks of your own")], found


def allowed(names):
    for name in names:
        try:
            entries = allow.load(name)
        except (allow.AllowError, OSError) as e:
            yield FAIL, "Allow file", str(e)
            continue
        over = len(allow.ended(entries))
        yield (FAIL if over else OK, "Allow file",
               f"{name}: {len(entries)} entries" + (f", {over} past the expires date" if over else ""))
        for text in allow.warnings(entries):
            yield WARN, "Allow file", text


def place(options):
    """The state file of sarab watch: is it one, and can Sarab write beside it?"""
    path = options.get("state")
    if not path:
        if options.get("syslog") or options.get("webhook"):
            yield WARN, "State file", "none set under [watch]: after a restart, lines written meanwhile are not checked"
        return
    folder = os.path.dirname(os.path.abspath(path))
    try:
        with tempfile.TemporaryFile(dir=folder):
            pass
        if os.path.exists(path):
            resume.read(path)
        yield OK, "State file", f"{path} can be written"
    except (resume.StateError, OSError) as e:
        yield FAIL, "State file", f"{path}: {e}"


def monitoring(options):
    path = options.get("status_file")
    if not path:
        return
    from .operations import StatusFile
    state = options.get("state")
    try:
        target = StatusFile(path, [state, state + ".new" if state else None])
        with tempfile.TemporaryFile(dir=target.path.parent):
            pass
    except (ValueError, OSError) as e:
        yield FAIL, "Watch status", str(e)
        return
    if options.get("heartbeat") == 0:
        yield WARN, "Watch status", "periodic updates disabled. Only startup and shutdown snapshots are written"
    else:
        yield OK, "Watch status", "status directory is writable"


def _target(kind, parse, address, private, online):
    try:
        host, port, encrypted, stream = parse(address)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip:
            net.check(ip, private, encrypted)
    except (ValueError, net.Refused) as e:
        return FAIL, kind, str(e)
    how = "encrypted" if encrypted else "NOT encrypted, so only inside your own network"
    if not online:
        return OK, kind, f"the address is well written, {how}. Not contacted: --online does that"
    try:
        if not stream:
            net.resolve(host, port, private, encrypted, socket.SOCK_DGRAM)
            return WARN, kind, "the name is known. UDP cannot say if a server listens: look for a test event in it"
        sock = net.connect(host, port, private, encrypted)
        if encrypted:
            sock = net.tls(sock, host)
        sock.close()
        return OK, kind, f"answers, {how}. Nothing was sent"
    except net.Refused as e:
        return FAIL, kind, str(e)
    except OSError as e:
        return WARN, kind, f"does not answer now ({e})"


def network(options, online):
    private = options.get("allow_private", False)
    if options.get("syslog"):
        yield _target("Syslog server", watch.Syslog.parse, options["syslog"], private, online)
    if options.get("webhook"):
        yield _target("Webhook", net.Poster.parse, options["webhook"], private, online)
    if any(os.environ.get(name) for name in PROXIES):
        yield WARN, "Proxy", "this computer sends web traffic through a proxy: it sees where a webhook goes. " \
                             "Syslog does not use it"
    file = os.environ.get("SSL_CERT_FILE")
    if file and not os.path.isfile(file):
        yield WARN, "Certificates", f"SSL_CERT_FILE names a file that is not there: {file}"
    yield OK, "VirusTotal", ("a key is set. It is used only when you ask" if virustotal.key_from_environment() else
                             "no key set. It is not needed")


def look(path=None, allow_files=(), online=False, choices=lambda s: None):
    """Every line, as (OK, WARN or FAIL, part, text)."""
    lines, found = settings(path, choices) if path else ([], None)
    options = found.options if found else {}
    names = [*(n for s in options.values() for n in s.get("allow", [])), *allow_files]
    parts = [system(), rules(), scanner(), lines, allowed(dict.fromkeys(names)), place(options.get("watch", {})),
             monitoring(options.get("watch", {})), network(options.get("watch", {}), online)]
    return [line for part in parts for line in part]


def counts(lines):
    return {k: sum(level == k for level, _, _ in lines) for k in (OK, WARN, FAIL)}


def summary(lines, *, online, strict):
    """Keep local paths and diagnostic text out of the automation report."""
    count = counts(lines)
    return {
        "schema_version": "1.0",
        "sarab_version": __version__,
        "online": online,
        "strict": strict,
        "passed": not (count[FAIL] or (strict and count[WARN])),
        "counts": count,
        "checks": [{"component": part, "status": level} for level, part, _ in lines],
    }


def render(lines, *, strict=False):
    count = counts(lines)
    text = [f"{level:5} {part:26} {reveal(said)}" for level, part, said in lines]
    end = ("Something is broken: see FAIL above." if count[FAIL] else
           "Strict mode: resolve warnings before deployment." if strict and count[WARN] else
           "Ready. Read the warnings above." if count[WARN] else "Ready.")
    return "\n".join([*text, "", f"{count[OK]} OK, {count[WARN]} warnings, {count[FAIL]} failed. {end}"])
