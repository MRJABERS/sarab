"""Local, aggregate status for service supervisors. No event text or destination addresses."""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

KIND = "sarab.watch"
MAX_SIZE = 65536


def snapshot(health, phase, checkpoint, now=None, *, waiting=None):
    # A disabled destination can still have undelivered messages in the checkpoint.
    delivery = {
        name: {"sent": 0, "pending": len(messages), "lost": 0, "rate_limited": 0}
        for name, messages in (waiting or {}).items() if messages and name in ("syslog server", "webhook")
    }
    for sender in health.senders:
        delivery[sender.name] = {"sent": sender.delivered, "pending": len(sender.line), "lost": sender.lost,
                                 "rate_limited": getattr(sender, "skipped", 0)}
    follower = health.follower
    behind = health.behind if follower.file.closed else follower.behind()
    return {
        "kind": KIND, "schema_version": "1.0", "sarab_version": __version__,
        "updated": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "phase": phase, "uptime_seconds": int(health.clock() - health.start),
        "checked": health.checked, "failed": health.failed, "findings": health.findings,
        "possible_gaps": health.gaps, "rotations": follower.replaced,
        "bytes_behind": behind, "partial_bytes": len(follower.partial),
        "source_available": not bool(follower.away), "checkpoint": checkpoint,
        "delivery": delivery,
    }


def read(path):
    with open(path, "rb") as source:
        data = source.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise ValueError("status file too large")
    try:
        report = json.loads(data.decode("utf-8"))
        if report["kind"] != KIND or report["schema_version"] != "1.0":
            raise ValueError
        if set(report) != {"kind", "schema_version", "sarab_version", "updated", "phase", "uptime_seconds",
                           "checked", "failed", "findings", "possible_gaps", "rotations", "bytes_behind",
                           "partial_bytes", "source_available", "checkpoint", "delivery"}:
            raise ValueError
        if not isinstance(report["sarab_version"], str) or not report["sarab_version"]:
            raise ValueError
        assess(report, 0)
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError) as e:
        raise ValueError("invalid Sarab status file") from e
    return report


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid counter")
    return value


def assess(report, max_age, max_backlog=None, now=None):
    """A stopped process, gaps and delivery issues need distinct operator responses."""
    stamp = datetime.fromisoformat(report["updated"])
    age = ((now or datetime.now(timezone.utc)) - stamp).total_seconds()
    issues = []
    if age < -5:
        issues.append("clock_skew")
    if age > max_age:
        issues.append("stale")
    phase = report["phase"]
    if phase not in ("starting", "running", "stopped", "error"):
        raise ValueError("invalid phase")
    if phase != "running":
        issues.append(phase)
    if type(report["source_available"]) is not bool:
        raise ValueError("invalid source status")
    if not report["source_available"]:
        issues.append("source_unavailable")
    if report["checkpoint"] not in ("off", "pending", "saved", "error"):
        raise ValueError("invalid checkpoint status")
    if report["checkpoint"] == "pending" and phase == "running":
        issues.append("checkpoint_pending")
    if report["checkpoint"] == "error":
        issues.append("checkpoint_failed")
    for key in ("checked", "findings", "rotations", "uptime_seconds", "partial_bytes"):
        _count(report[key])
    if _count(report["failed"]):
        issues.append("unchecked_lines")
    if _count(report["possible_gaps"]):
        issues.append("possible_gaps")
    backlog = report["bytes_behind"]
    if backlog is None:
        issues.append("unknown_backlog")
    else:
        _count(backlog)
        if max_backlog is not None and backlog > max_backlog:
            issues.append("backlog")
    deliveries = report["delivery"]
    if not isinstance(deliveries, dict) or set(deliveries) - {"syslog server", "webhook"}:
        raise ValueError("invalid destinations")
    for name, delivery in sorted(deliveries.items()):
        if not isinstance(delivery, dict) or set(delivery) != {"sent", "pending", "lost", "rate_limited"}:
            raise ValueError("invalid delivery counters")
        _count(delivery["sent"])
        for key in ("lost", "pending", "rate_limited"):
            if _count(delivery[key]):
                issues.append(name.split()[0] + "_" + key)
    return int(age), issues


class StatusFile:
    """Publish whole snapshots. A failed write must not interrupt log processing."""

    def __init__(self, path, protected):
        self.path = Path(path)
        if self.path.is_symlink() or any(self.path.resolve() == Path(p).resolve() for p in protected if p):
            raise ValueError("choose a separate path for the status file")
        if self.path.exists():
            read(self.path)  # never replace an unrelated file
        self.started = self.problem = False

    def write(self, report):
        name = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False, encoding="utf-8") as out:
                name = out.name
                json.dump(report, out)
                out.write("\n")
            os.replace(name, self.path)
            name = None
            self.started = True
        finally:
            if name is not None:
                Path(name).unlink(missing_ok=True)
