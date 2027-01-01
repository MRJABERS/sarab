"""The commands: sarab scan, sarab web, sarab test, sarab export, sarab rules."""
import argparse
import json
import os
import signal
import sys
import threading
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from types import SimpleNamespace

from . import __version__, allow, batch, changes, code, config, operations, output, packs, resume, virustotal
from .checks import SEVERITIES
from .display import reveal
from .engine_check import check
from .hashes import best
from .matcher import load_rules
from .measure import false_alarms, measure, scanner_alarms
from .normal import NORMAL
from .report import build, text_summary
from .scan import describe
from .tricks import TRICKS

OUR_RULES = Path(__file__).with_name("rules")


NO_KEY = f"""--virustotal needs your own VirusTotal key. Get a free one at https://www.virustotal.com, then set it:
    Windows PowerShell:  $env:{virustotal.KEY} = "your key"
    Linux and macOS:     export {virustotal.KEY}="your key"
Without a key, every finding with a hash still has a link to its VirusTotal page."""


def ask_virustotal(results, key):
    """Adds VirusTotal's answer to each disguised file, and to hashes the log gives without a file name.
    Hashes of other files in the record are left out, to save the person's questions. True if all went well."""
    files = [f for _, r in results for finding in r.findings for f in finding.files if f["flagged"] or not f["file"]]
    values = [best(f)[1] for f in files]
    if not values:
        print("No disguised file in these findings has a hash in the log, so VirusTotal was not asked.",
              file=sys.stderr)
        return True
    print(f"Asking VirusTotal about {len(set(values))} file{'s' * (len(set(values)) > 1)}. Only the hash "
          "of each file leaves this computer. "
          "A free key is not allowed for business work.", file=sys.stderr)
    problem = None
    try:
        done = virustotal.lookup_all(values, key, lambda message: print(message, file=sys.stderr))
    except virustotal.VirusTotalError as e:
        done, problem = e.done, e
        print(f"{e} {len(done)} of {len(set(values))} files were checked.", file=sys.stderr)
    for f, value in zip(files, values, strict=True):
        if value in done:
            f["virustotal"] = done[value]
    return problem is None


def warn_about(rules):
    for warning in allow.warnings(rules or []):
        print(warning, file=sys.stderr)


def cmd_scan(a):
    status, results, text = 0, [], []
    if a.format == "summary" and (a.json or a.baseline or a.virustotal):
        print("Summary mode cannot be combined with --json, --baseline or --virustotal.", file=sys.stderr)
        return 2
    if a.min_records < 0:
        print("--min-records must be zero or greater.", file=sys.stderr)
        return 2
    key = virustotal.key_from_environment()
    if a.virustotal and not key:
        print(NO_KEY, file=sys.stderr)
        return 2
    form = "json" if a.json else a.format
    rules = None
    if a.allow:
        try:
            rules = allow.load(a.allow)
        except allow.AllowError as e:
            print(e, file=sys.stderr)
            return 2
    warn_about(rules)
    names = batch.expand(a.files)
    if not names:
        print("No log files found there.", file=sys.stderr)
        if form != "summary":
            return 2
        status = 2
    jobs = a.jobs if a.jobs else batch.default_jobs()
    custom = (a.settings.checks, a.settings.advice) if a.settings and a.settings.checks else None
    limit = 0 if form == "summary" else a.limit
    unreadable, partial_files = [], []
    scans = batch.scan_files(names, a.encoding, limit, rules, jobs, custom)
    for number, (name, report, error) in enumerate(scans, 1):
        shown = reveal(name)                            # a file name can hold tricks too
        if error:
            prefix = f"Input {number} ({shown})" if form == "summary" else shown
            print(f"{prefix}: {error}", file=sys.stderr)
            status = 2
            if report is None:
                unreadable.append(number)
                continue
            partial_files.append(number)
        results.append((name, report))
    checked = sum(r.records for _, r in results)
    if checked < a.min_records:
        print(f"Only {checked} records checked. Expected at least {a.min_records}.", file=sys.stderr)
        status = 2
    if a.virustotal and not ask_virustotal(results, key):
        status = 2
    for name, report in results:
        shown = reveal(name)
        if form == "text":
            text += [describe(f) + "\n" for f in report.findings]
            counts = (", ".join(f"{report.counts[s]} {s}" for s in SEVERITIES if report.counts[s])
                      or "nothing suspicious")
            if report.allowed_count:
                counts += f" ({report.allowed_count} more allowed by {allow.names(a.allow)})"
            text.append(f"{shown}: {report.records} records checked, {counts}")
            if report.total > len(report.findings):
                text.append(f"Only the first {len(report.findings)} are shown. Use --limit to see more.")
    if form == "text" and len(results) > 1:
        total = ", ".join(f"{sum(r.counts[s] for _, r in results)} {s}" for s in SEVERITIES
                          if any(r.counts[s] for _, r in results)) or "nothing suspicious"
        text.append(f"In all: {len(results)} files, {sum(r.records for _, r in results)} records, {total}")
    threshold_hit = any(output.at_least(s, a.fail_on) for _, r in results for s in SEVERITIES if r.counts[s])
    if status == 0 and threshold_hit:
        status = 1
    if form == "summary":
        result = output.scan_summary(results, unreadable, partial_files, a.min_records,
                                     a.fail_on, threshold_hit, status)
    elif form == "text":
        result = "\n".join(text) + "\n" if text else ""
    else:
        result = {"json": output.json_lines, "csv": output.csv_text,
                  "sarif": partial(output.sarif, hide_allowed=a.hide_allowed),
                  "html": output.html_report, "cef": output.cef_lines}[form](results)
    if a.baseline:
        Path(a.baseline).write_text(allow.baseline(results), encoding="utf-8")
        print(f"Allow file with every finding saved to {Path(a.baseline).resolve()}. Check it, then use --allow.",
              file=sys.stderr)
    if a.out:
        Path(a.out).write_text(result, encoding="utf-8", newline="")
        print(f"Saved to {Path(a.out).resolve()}", file=sys.stderr)
    else:
        sys.stdout.write(result)
    return status


def cmd_status(a):
    """Evaluate a local watcher snapshot without connecting to the watcher or opening its log."""
    if a.max_age <= 0 or (a.max_backlog is not None and a.max_backlog < 0):
        print("--max-age must be positive and --max-backlog must be nonnegative.", file=sys.stderr)
        return 2
    try:
        report = operations.read(a.file)
        age, issues = operations.assess(report, a.max_age, a.max_backlog)
    except (OSError, ValueError) as error:
        print(f"Cannot read watch status: {reveal(str(error))}", file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps({"schema_version": "1.0", "healthy": not issues, "age_seconds": age,
                          "issues": issues, "snapshot": report}))
    else:
        label = "Attention: " + ", ".join(issues) if issues else "OK"
        behind = report["bytes_behind"] if report["bytes_behind"] is not None else "unknown"
        print(f"{label} ({age}s old). {report['checked']} lines checked, {report['failed']} unchecked, "
              f"{report['findings']} findings, {behind} bytes behind.")
    return int(bool(issues))


def cmd_watch(a):
    from . import watch
    try:
        protected = [a.file, a.state, a.config, a.state + ".new" if a.state else None]
        if a.status_file is not None and not a.status_file.strip():
            raise ValueError("--status-file must name a file")
        monitor = operations.StatusFile(a.status_file, protected) if a.status_file else None
        syslog = watch.Syslog(a.syslog, a.allow_private) if a.syslog else None
        hook = watch.Webhook(a.webhook, private=a.allow_private, kind=a.webhook_format) if a.webhook else None
    except (ValueError, OSError) as e:
        print(e, file=sys.stderr)
        return 2
    if not Path(a.file).is_file():
        print(f"Not found: {a.file}", file=sys.stderr)
        return 2
    try:
        state = resume.State(a.state, a.file) if a.state else None
    except resume.StateError as e:
        print(e, file=sys.stderr)
        return 2

    def emit(finding):
        if a.format == "json":
            print(output.json_lines([(a.file, SimpleNamespace(findings=[finding]))]), end="", flush=True)
        elif a.format == "cef":
            print(watch.cef(a.file, finding), flush=True)
        else:
            print(describe(finding) + "\n", flush=True)
        if syslog:
            syslog.send(watch.cef(a.file, finding, watch.LONGEST_VALUE), finding.severity)
        if hook:
            hook.send(a.file, finding)

    senders = [s for s in (syslog, hook) if s]
    waiting = state.waiting if state else {}
    for s in senders:
        s.restore(waiting.pop(s.name, []))
    spot = state.place if state else None

    def save(place):
        nonlocal spot
        spot = place
        if state and (problem := state.save(place, waiting | {s.name: s.waiting() for s in senders})):
            print(problem, file=sys.stderr)

    if a.heartbeat is not None and not (a.heartbeat == 0 or 1 <= a.heartbeat <= 7 * 86400):
        print("--heartbeat takes 0, or 1 to 604800 seconds.", file=sys.stderr)
        return 2
    deadline = None
    where = f" from line {spot['line'] + 1}" if spot else ""

    def tell(text):
        if syslog and a.heartbeat is not None:          # only if asked: a SIEM may make an alarm of every message
            syslog.send(watch.heartbeat(a.file, text), "info")

    health = watch.Health(a.file, 3600 if a.heartbeat is None else a.heartbeat, senders, tell)

    def publish(phase):
        if monitor is None:
            return
        checkpoint = ("off" if not state else "error" if state.problem else
                      "pending" if state.saved is None else "saved")
        monitor.write(operations.snapshot(health, phase, checkpoint, waiting=waiting))

    def ready():
        nonlocal deadline
        publish("starting")
        if a.stop_after:
            deadline = time.monotonic() + a.stop_after
        print(f"Watching {a.file}{where}. Press Ctrl+C to stop.", file=sys.stderr, flush=True)

    def update(poll_finished=False):
        nonlocal next_update, refresh_after_poll
        now = time.monotonic()
        if now < next_update and not (poll_finished and refresh_after_poll):
            return
        # Replace a mid-batch sample as soon as the checkpoint and delivery counts settle.
        refresh_after_poll = not poll_finished
        next_update = now + (60 if a.heartbeat is None else a.heartbeat)
        try:
            publish("running")
        except OSError as e:
            if not monitor.problem:
                print(f"Cannot update watch status: {reveal(str(e))}", file=sys.stderr)
            monitor.problem = True
        else:
            if monitor.problem:
                print("Watch status updates resumed.", file=sys.stderr)
            monitor.problem = False

    next_update = 0.0
    refresh_after_poll = False
    phase = "error"
    if monitor and a.heartbeat != 0:
        health.on_poll = update
    try:
        with stop_signals() as asked:
            watch.follow(a.file, emit, a.from_start, a.interval, encoding=a.encoding,
                         stop=lambda: bool(asked) or deadline is not None and time.monotonic() > deadline,
                         idle=lambda: [s.flush() for s in senders], place=spot, save=save, ready=ready,
                         health=health)
        phase = "stopped"
    except KeyboardInterrupt:
        phase = "stopped"
    except (OSError, LookupError) as e:
        print(f"{a.file}: {e}", file=sys.stderr)
        return 2
    finally:
        for s in senders:
            s.close(kept=state is not None and not state.problem)
        if health.follower:
            health.end()
        if spot:
            save(spot)                                  # what was sent just now does not wait any more
        if monitor and monitor.started:
            publish(phase)
    return 0


@contextmanager
def stop_signals():
    """A list that gets an item when Sarab should stop: Ctrl+C, or a service manager that ends the program. The line
    that is being checked is finished first. A second Ctrl+C stops at once."""
    asked = []

    def stop(number, frame):
        if asked:
            raise KeyboardInterrupt
        asked.append(number)

    if threading.current_thread() is not threading.main_thread():
        yield asked
        return
    before = {number: signal.signal(number, stop) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield asked
    finally:
        for number, old in before.items():
            signal.signal(number, old)


def cmd_code(a):
    rules = None
    if a.allow:
        try:
            rules = allow.load(a.allow)
        except allow.AllowError as e:
            print(e, file=sys.stderr)
            return 2
    paths = a.paths or ["."]
    if a.diff and (a.since or a.paths):
        print("--diff reads only the patch: leave out --since and the folders", file=sys.stderr)
        return 2
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        print(f"Not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    allowed = (lambda f, name: allow.reason(rules, f, name)) if rules else None
    try:
        if a.diff:
            data = sys.stdin.buffer.read() if a.diff == "-" else Path(a.diff).read_bytes()
            patch = changes.parse(data.decode("utf-8", "replace"))
            results, read, skipped = code.scan_patch(patch, exclude=a.exclude, allow=allowed)
        else:
            changed = changes.since(a.since, paths) if a.since else None
            results, read, skipped = code.scan_code(paths, exclude=a.exclude, allow=allowed, changed=changed)
    except changes.ChangeError as e:
        print(e, file=sys.stderr)
        return 2
    warn_about(rules)
    if a.format == "text":
        lines = [f"{reveal(name)}, {describe(f).split(chr(10), 1)[0]}\n    where:  {f.where}, {f.field}\n"
                 + describe(f).split("\n", 2)[2] + "\n" for name, r in results for f in r.findings]
        total = sum(r.counts[s] for _, r in results for s in SEVERITIES)
        allowed = sum(r.allowed_count for _, r in results)
        lines.append(f"{read} files checked, {total or 'nothing suspicious'} found"
                     + (f" ({allowed} more allowed by {allow.names(a.allow)})" if allowed else "")
                     + (f"; {len(skipped)} binary or very big files skipped" if skipped else ""))
        result = "\n".join(lines) + "\n"
    elif a.format == "sarif":
        result = output.sarif(results, code.CODE_CHECKS, a.hide_allowed)
    elif a.format == "html":
        result = output.html_report(results, "Sarab code check", f"{read} files")
    else:
        result = {"json": output.json_lines, "csv": output.csv_text}[a.format](results)
    if a.baseline:
        Path(a.baseline).write_text(allow.baseline(results), encoding="utf-8")
        print(f"Allow file with every finding saved to {Path(a.baseline).resolve()}", file=sys.stderr)
    if a.out:
        Path(a.out).write_text(result, encoding="utf-8", newline="")
        print(f"Saved to {Path(a.out).resolve()}", file=sys.stderr)
    else:
        sys.stdout.write(result)
    worst = [s for _, r in results for s in SEVERITIES if r.counts[s]]
    return 1 if any(output.at_least(s, a.fail_on) for s in worst) else 0


def cmd_config(a):
    """Checks a settings file and everything it names, and shows what the settings are in the end."""
    try:
        settings = config.load(a.file)
        for command in config.OPTIONS:
            check_choices(a.subs[command], settings, command)
        settings.apply()                                # an allow file can name one of the team's own checks
        files = list(dict.fromkeys(f for section in settings.options.values() for f in section.get("allow", [])))
        rules = [(f, allow.load(f)) for f in files]
    except (config.ConfigError, allow.AllowError) as e:
        print(e, file=sys.stderr)
        return 2
    print(reveal(f"Read: {', then '.join(settings.files)}"))
    for command, section in settings.options.items():
        if section:
            print(f"\n[{command}]")
        for key, value in section.items():
            if key == "webhook":                        # its address is a secret: whoever has it can post
                value = "(not shown, because it is a secret)"
            line = f"{key.replace('_', '-')} = {json.dumps(value, ensure_ascii=False)}"
            print(reveal(f"  {line:45} from {settings.sources[command, key]}"))
    if settings.checks:
        print("\nYour own checks")
    for c in settings.checks:
        print(reveal(f"  {c.id} ({c.severity}){'':10} from {settings.sources['check', c.id]}"))
    if rules:
        print("\nAllow files")
    for name, entries in rules:
        print(reveal(f"  {name}: {len(entries)} entries, {len(allow.ended(entries))} have ended"))
    everything = [r for _, entries in rules for r in entries]
    warn_about(everything)
    return 1 if allow.ended(everything) else 0


def cmd_doctor(a):
    """Checks this computer, Sarab itself and the settings. Works without a network."""
    from . import doctor

    def choices(settings):
        for command in config.OPTIONS:
            check_choices(a.subs[command], settings, command)
    lines = doctor.look(a.settings_file, a.allow or [], a.online, choices)
    report = doctor.summary(lines, online=a.online, strict=a.strict)
    print(json.dumps(report) if a.format == "json" else doctor.render(lines, strict=a.strict))
    return 0 if report["passed"] else 1


def check_choices(parser, settings, command):
    """Stops if an option has a value that its command does not know, such as format = "pdf"."""
    options = settings.options.get(command, {})
    for action in parser._actions:
        if action.dest in options and action.choices and options[action.dest] not in action.choices:
            raise config.ConfigError(f"{settings.sources[command, action.dest]}: {action.dest.replace('_', '-')} "
                                     f"must be one of {', '.join(action.choices)}")


def cmd_web(a):
    if a.window:
        from .app import run
        return run()
    from .web import serve
    try:
        serve(a.port, not a.no_browser)
    except OSError as e:
        print(f"Could not start on port {a.port}: {e}. Try another one with --port.", file=sys.stderr)
        return 2
    return 0


def cmd_export(a):
    """All made-up events, one JSON object per line, to load into your own SIEM lab."""
    rows = [{"sarab": f"{t.id}/{kind}", **e}
            for t in TRICKS for kind, e in (("plain", t.plain), ("tricked", t.tricked))]
    rows += [{"sarab": "normal", **e} for e in NORMAL]
    Path(a.file).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    print(f"{len(rows)} events written to {a.file}")
    return 0


def cmd_test(a):
    folder = Path(a.sigma) / "rules"
    if not folder.is_dir():
        print(f"no 'rules' folder in {a.sigma}. Get one with: git clone --depth 1 https://github.com/SigmaHQ/sigma",
              file=sys.stderr)
        return 2
    public, problems = load_rules(folder)
    ours, _ = load_rules(OUR_RULES)
    print(f"{len(public)} public rules loaded, {len(problems)} could not be read\n")
    if a.check_engine:
        good, bad, blocked = check(public, a.sigma)
        print(f"Engine check: {good} of {good + len(bad)} sample events matched the right rule, "
              f"{len(blocked)} were missing or blocked (antivirus can do this)")
        for title, why in bad:
            print(f"    {title}: {why}")
        print()
    results = measure(public, ours)
    print(text_summary(results))
    unchecked = max(r.unchecked for r in results)
    if unchecked:
        print(f"\n{unchecked} public rules use something Sarab can't check yet, so they were left out")
    alarms = false_alarms(public), false_alarms(ours), scanner_alarms()
    print(f"\nFalse alarms on {len(NORMAL)} normal events: public rules {len(alarms[0])}, "
          f"suggested rules {len(alarms[1])}, Sarab's scanner {len(alarms[2])}")
    Path(a.out).write_text(build(results, len(public), *alarms), encoding="utf-8")
    print(f"Report: {Path(a.out).resolve()}")
    return 0


def cmd_rules(a):
    if not a.to:
        print("Ready-made rule packs. Show one with: sarab rules --to NAME\n")
        for name in packs.targets():
            pack = packs.load(name)
            done = sum("query" in r for r in pack["rules"])
            print(f"  {name:15} {pack['title']} ({done} of {len(pack['rules'])} rules)")
        return 0
    try:
        pack = packs.load(a.to)
    except KeyError:
        print(f"No pack called {a.to}. Choose one of: {', '.join(packs.targets())}", file=sys.stderr)
        return 2
    if a.out:
        print(f"{packs.write(pack, a.out)} rules written to {Path(a.out).resolve()}")
    else:
        print(packs.render(pack))
    return 0


def main(argv=None):
    """Runs one command. Problems outside Sarab, such as a full disk, give a message and exit code 2."""
    try:
        return _main(argv)
    except BrokenPipeError:                             # the reader of a pipe stopped, as in: sarab scan x | head
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
        return 0
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130
    except OSError as e:
        print(f"sarab: {e}", file=sys.stderr)
        return 2


def _main(argv):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")      # Arabic in the Windows console
    ap = argparse.ArgumentParser(prog="sarab",
                                 description="Finds text in security logs that does not mean what it shows.")
    ap.add_argument("--version", action="version", version=f"sarab {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("watch", help="follow a growing log and report findings as they happen")
    s.add_argument("file", help="the log file to follow (JSON lines or text)")
    s.add_argument("--format", choices=["text", "json", "cef"], default="text", help="how findings are printed")
    s.add_argument("--syslog", help="also send each finding as CEF to this syslog server: HOST:PORT for UDP, "
                                      "tcp://HOST:PORT, or tls://HOST:PORT for encrypted")
    s.add_argument("--webhook", help="also post each finding to this chat webhook (Slack, Teams), at most 20 a minute")
    s.add_argument("--webhook-format", choices=["auto", "text", "teams"], default="auto",
                   help="text: Slack and most chats. teams: a card for a Teams workflow. auto: by the address")
    s.add_argument("--allow-private", action="store_true",
                   help="the syslog server or webhook may be inside your own network")
    s.add_argument("--from-start", action="store_true", help="check what is already in the file first")
    s.add_argument("--state", metavar="FILE", help="remember the place in this file, so a restart goes on from there. "
                                                   "One state file for each log")
    s.add_argument("--heartbeat", type=float, metavar="SECONDS", help="how often to write that Sarab still works, with "
                   "numbers (default: every hour; 0: only at the end). If you set it, --syslog gets it too")
    s.add_argument("--encoding", help="for older logs, for example cp1256 for Arabic Windows")
    s.add_argument("--config", help="a settings file with your own checks")
    s.add_argument("--interval", type=float, default=1.0, help=argparse.SUPPRESS)
    s.add_argument("--stop-after", type=float, default=0, help=argparse.SUPPRESS)
    s.add_argument("--status-file", help="write a local JSON health snapshot at startup, periodically and on exit")
    s.set_defaults(run=cmd_watch)
    subs = {"watch": s}
    s = sub.add_parser("scan", help="check log files (.evtx, JSON, CSV or text)")
    s.add_argument("files", nargs="+", help="log files or folders (.gz too), wildcards, or - for standard input")
    s.add_argument("--jobs", type=int, default=0, help="files to scan at the same time (default: one per CPU core)")
    s.add_argument("--format", choices=["text", "json", "csv", "sarif", "html", "cef", "summary"], default="text",
                   help="json: one object per finding; summary: counts and completion status without log text")
    s.add_argument("--min-records", type=int, default=0, help="exit with code 2 if fewer records were checked")
    s.add_argument("--json", action="store_true", help="the same as --format json")
    s.add_argument("--out", help="save the results to this file")
    s.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never",
                   help="exit with code 1 if anything this serious or worse is found (for pipelines)")
    s.add_argument("--allow", help="a TOML file of findings you checked and decided are safe")
    s.add_argument("--hide-allowed", action="store_true",
                   help="leave allowed findings out of SARIF, for GitHub, which may show them as open")
    s.add_argument("--baseline", help="write an allow file with every finding of this scan, to start from")
    s.add_argument("--virustotal", action="store_true",
                   help="ask VirusTotal about the disguised files, when the log has their hash. Sends only the hash, "
                        f"with your own key from the {virustotal.KEY} environment variable")
    s.add_argument("--limit", type=int, default=200, help="most findings to show per file (default 200)")
    s.add_argument("--encoding", help="for older logs, for example cp1256 for Arabic Windows")
    s.add_argument("--config", help="a settings file with default options and your own checks")
    s.set_defaults(run=cmd_scan)
    subs["scan"] = s
    s = sub.add_parser("status", help="check the age, backlog and delivery status of a running watcher")
    s.add_argument("file", help="the JSON file written by watch --status-file")
    s.add_argument("--max-age", type=int, default=180, help="maximum snapshot age in seconds (default 180)")
    s.add_argument("--max-backlog", type=int, help="maximum unread bytes")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.set_defaults(run=cmd_status)
    s = sub.add_parser("web", help="open the web page on this computer")
    s.add_argument("--port", type=int, default=8642)
    s.add_argument("--no-browser", action="store_true")
    s.add_argument("--window", action="store_true", help="open as an app window; closing it stops Sarab")
    s.set_defaults(run=cmd_web)
    s = sub.add_parser("test", help="test the tricks against public Sigma rules")
    s.add_argument("--sigma", required=True, help="folder with a copy of github.com/SigmaHQ/sigma")
    s.add_argument("--out", default="report.html")
    s.add_argument("--check-engine", action="store_true", help="check the rule matcher on Sigma's own sample events")
    s.set_defaults(run=cmd_test)
    s = sub.add_parser("export", help="write the made-up events for your own SIEM lab")
    s.add_argument("file")
    s.set_defaults(run=cmd_export)
    s = sub.add_parser("code", help="check source code for Trojan Source, hidden messages and fake names")
    s.add_argument("paths", nargs="*", help="files or folders (this folder if you name none)")
    s.add_argument("--since", metavar="REF", help="only lines added since this branch, tag or commit (needs git)")
    s.add_argument("--diff", metavar="FILE", help="only the lines that a patch adds, or - for standard input")
    s.add_argument("--format", choices=["text", "json", "csv", "sarif", "html"], default="text")
    s.add_argument("--out", help="save the results to this file")
    s.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never",
                   help="exit with code 1 if anything this serious or worse is found")
    s.add_argument("--allow", help="a TOML file of findings you checked and decided are safe")
    s.add_argument("--hide-allowed", action="store_true",
                   help="leave allowed findings out of SARIF, for GitHub, which may show them as open")
    s.add_argument("--baseline", help="write an allow file with every finding, to start from")
    s.add_argument("--exclude", action="append", default=[], help="skip files matching this pattern, e.g. '*.min.js'")
    s.add_argument("--config", help="a settings file with default options")
    s.set_defaults(run=cmd_code)
    subs["code"] = s
    s = sub.add_parser("rules",
                       help="Sarab's rules ready for Splunk, Elastic, Microsoft Sentinel and Defender, "
                            "QRadar, or Palo Alto Cortex")
    s.add_argument("--to", help="the SIEM: " + ", ".join(packs.targets()))
    s.add_argument("--out", help="a folder: one file per rule, instead of printing them")
    s.set_defaults(run=cmd_rules)
    s = sub.add_parser("config", help="check a settings file, and show what the settings are in the end")
    s.add_argument("file", help="the settings file, such as sarab.toml")
    s.set_defaults(run=cmd_config, subs=subs)
    s = sub.add_parser("doctor", help="check that Sarab, its rules, your settings and your allow files are ready")
    s.add_argument("--config", dest="settings_file", help="also check this settings file and what it names")
    s.add_argument("--allow", action="append", metavar="FILE", help="also check this allow file")
    s.add_argument("--online", action="store_true",
                   help="also connect to the syslog server and webhook of the settings. Sends no data")
    s.add_argument("--format", choices=["text", "json"], default="text",
                   help="use json for a summary without local paths or diagnostic messages")
    s.add_argument("--strict", action="store_true", help="exit with code 1 on warnings as well as failures")
    s.set_defaults(run=cmd_doctor, subs=subs)
    a = ap.parse_args(argv)
    a.settings = None
    if getattr(a, "config", None):
        try:
            a.settings = config.load(a.config)
            check_choices(subs[a.command], a.settings, a.command)
        except config.ConfigError as e:
            print(e, file=sys.stderr)
            return 2
        subs[a.command].set_defaults(**a.settings.options.get(a.command, {}))   # the command line still wins
        settings = a.settings
        a = ap.parse_args(argv)
        a.settings = settings
        settings.apply()
    return a.run(a)


if __name__ == "__main__":
    sys.exit(main())
