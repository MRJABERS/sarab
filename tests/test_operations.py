"""Service health reports, recovery and operator exit policies."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from sarab import operations, watch
from sarab.__main__ import main


class WatchStatusTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "private-source.log"
        self.source.write_bytes(b"regular activity\n")
        self.path = self.root / "watch.json"
        self.state = self.root / "watch.state"
        self.config = self.root / "watch.toml"

    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(map(str, args)))
        return code, out.getvalue(), err.getvalue()

    def follow(self, *args):
        return self.command("watch", self.source, "--from-start", "--interval", "0.01", "--stop-after", "0.2", *args)

    def check(self, code, *options):
        actual, out, err = self.command("status", self.path, "--format", "json", *options)
        self.assertEqual(actual, code, err)
        result = json.loads(out)
        self.assertEqual(result["healthy"], not code)
        return result

    def sample(self, **changes):
        health = watch.Health(self.source, clock=lambda: 0)
        health.follower = watch.Follower(self.source)
        try:
            data = operations.snapshot(health, "running", "off")
        finally:
            health.follower.file.close()
        return {**data, **changes}

    def write(self, **changes):
        self.path.write_text(json.dumps(self.sample(**changes)), encoding="utf-8")

    def test_watcher_lifecycle_and_restart(self):
        seen = []
        real = operations.StatusFile.write

        def observe(target, report):
            real(target, report)
            seen.append(operations.read(target.path))

        with mock.patch.object(operations.StatusFile, "write", observe):
            code, _, err = self.follow("--state", self.state, "--status-file", self.path)
        self.assertEqual(code, 0, err)
        self.assertEqual([d["phase"] for d in seen], ["starting", "running", "stopped"])
        self.assertEqual(seen[1]["checked"], 1)
        self.assertEqual(seen[1]["checkpoint"], "saved")
        self.assertEqual(self.check(1)["issues"], ["stopped"])
        with self.source.open("ab") as out:
            out.write(b"another line\nunfinished")
        self.assertEqual(self.follow("--state", self.state, "--status-file", self.path)[0], 0)
        report = self.check(1)["snapshot"]
        self.assertEqual(report["checked"], 1)
        self.assertEqual(report["partial_bytes"], 10)
        self.assertNotIn("private-source", json.dumps(report))
        self.assertNotIn("unfinished", json.dumps(report))
        self.assertNotIn(self.root.name, json.dumps(report))
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o077, 0)

    def test_rotated_batch_matches_scan_across_restart(self):
        fixture = Path(__file__).resolve().parents[1] / "integrations/validation/events.jsonl"
        records = fixture.read_bytes().splitlines(keepends=True)
        code, expected, err = self.command("scan", fixture, "--format", "json")
        self.assertEqual(code, 0, err)

        def run(expected_count):
            code, found, err = self.command("watch", self.source, "--from-start", "--state", self.state,
                                            "--status-file", self.path, "--format", "json",
                                            "--interval", "0.01", "--stop-after", "1")
            self.assertEqual(code, 0, err)
            report = self.check(1)
            self.assertEqual(report["issues"], ["stopped"])
            self.assertEqual(report["snapshot"]["checked"], expected_count)
            self.assertEqual(report["snapshot"]["checkpoint"], "saved")
            self.assertEqual(report["snapshot"]["bytes_behind"], 0)
            return [json.loads(line)["id"] for line in found.splitlines()]

        self.source.write_bytes(b"".join(records[:7]))
        received = run(7)
        with self.source.open("ab") as old:
            old.write(b"".join(records[7:12]))
        self.source.rename(self.root / (self.source.name + ".1"))
        self.source.write_bytes(b"".join(records[12:]))
        received.extend(run(len(records) - 7))
        self.assertEqual(self.check(1)["snapshot"]["rotations"], 1)
        self.assertEqual(len(received), 17)
        self.assertCountEqual(received, [json.loads(line)["id"] for line in expected.splitlines()])

    def test_healthy_and_backlog_limit(self):
        self.write(bytes_behind=100)
        self.assertEqual(self.check(0, "--max-backlog", 100)["issues"], [])
        self.assertEqual(self.check(1, "--max-backlog", 99)["issues"], ["backlog"])
        self.assertIn("100 bytes behind", self.command("status", self.path)[1])
        self.write(bytes_behind=None)
        self.assertEqual(self.check(1)["issues"], ["unknown_backlog"])

    def test_delivery_and_source_issues(self):
        self.write(source_available=False, failed=2, possible_gaps=1, checkpoint="error",
                   delivery={"webhook": {"sent": 6, "lost": 1, "pending": 3, "rate_limited": 2}})
        self.assertCountEqual(self.check(1)["issues"], ["source_unavailable", "unchecked_lines", "possible_gaps",
                                                        "checkpoint_failed", "webhook_lost", "webhook_pending",
                                                        "webhook_rate_limited"])

    def test_stale_clock_and_boundary(self):
        now = datetime.now(timezone.utc)
        for age, issues in [(10, []), (11, ["stale"]), (-10, ["clock_skew"])]:
            sample = self.sample(updated=(now - timedelta(seconds=age)).isoformat())
            self.assertEqual(operations.assess(sample, 10, now=now), (age, issues))
        self.write(updated=(now - timedelta(hours=1)).isoformat())
        self.assertEqual(self.check(1)["issues"], ["stale"])

    def test_invalid_and_missing_reports(self):
        self.assertEqual(self.command("status", self.path)[0], 2)
        for text in ("", "{", "null", "[]", " " * 65537, '{"kind":"other"}'):
            self.path.write_text(text, encoding="utf-8")
            self.assertEqual(self.command("status", self.path)[0], 2)
        for fields in ({"checked": -1}, {"failed": True}, {"updated": "2026-10-17"}, {"phase": "unknown"},
                       {"extra": "discard"}, {"delivery": {"webhook": {}}}, {"schema_version": "9.1"}):
            self.write(**fields)
            self.assertEqual(self.command("status", self.path)[0], 2, fields)
        self.write()
        for flag, value in (("--max-age", 0), ("--max-backlog", -1)):
            self.assertEqual(self.command("status", self.path, flag, value)[0], 2)

    def test_distinct_files_and_no_unrelated_replacement(self):
        self.path.write_bytes(b"unrelated content")
        for target in (self.source, self.state, self.path, str(self.state) + ".new"):
            code, _, _ = self.follow("--status-file", target, "--state", self.state)
            self.assertEqual(code, 2)
        self.assertEqual(self.path.read_bytes(), b"unrelated content")
        self.assertEqual(self.source.read_bytes(), b"regular activity\n")
        self.assertFalse(self.state.exists())

    def test_atomic_replace_and_cleanup_on_failure(self):
        self.write()
        before = self.path.read_bytes()
        files = set(self.root.iterdir())
        with mock.patch.object(operations.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                operations.StatusFile(self.path, []).write(self.sample(checked=25))
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual(files, set(self.root.iterdir()))

    def test_periodic_write_failure_does_not_stop_processing(self):
        real = operations.StatusFile.write

        def fail_once(target, report):
            if report["phase"] == "running":
                raise OSError("disk full")
            real(target, report)

        with mock.patch.object(operations.StatusFile, "write", fail_once):
            code, _, err = self.follow("--status-file", self.path)
        self.assertEqual(code, 0)
        self.assertIn("Cannot update watch status", err)
        self.assertEqual(self.check(1)["snapshot"]["checked"], 1)

    def test_start_failure_is_visible(self):
        code, _, err = self.follow("--status-file", self.root / "missing" / "monitor.json")
        self.assertEqual(code, 2)
        self.assertNotIn("Watching ", err)

    def test_config_and_doctor(self):
        self.config.write_text(f'[watch]\nstatus-file = {json.dumps(str(self.path))}\nheartbeat = 0\n', encoding="utf-8")
        self.assertEqual(self.follow("--config", self.config)[0], 0)
        self.assertEqual(self.check(1)["issues"], ["stopped"])
        code, text, _ = self.command("doctor", "--config", self.config, "--strict")
        self.assertEqual(code, 1)
        self.assertIn("periodic updates disabled", text)
        for option in ('status-file = ""', 'heartbeat = 604801'):
            self.config.write_text("[watch]\n" + option, encoding="utf-8")
            self.assertEqual(self.command("config", self.config)[0], 2)

    def test_progress_is_published_before_the_first_batch_finishes(self):
        self.source.write_bytes(b"normal line\n" * 50)
        writes = []
        real = operations.StatusFile.write

        def observe(target, report):
            writes.append(report)
            real(target, report)

        with mock.patch.object(operations.StatusFile, "write", observe):
            self.assertEqual(self.follow("--state", self.state, "--status-file", self.path)[0], 0)
        running = [r for r in writes if r["phase"] == "running"]
        self.assertGreater(running[0]["bytes_behind"], 0)
        self.assertEqual(running[-1]["checked"], 50)
        self.assertEqual(running[-1]["bytes_behind"], 0)
        self.assertEqual(running[-1]["checkpoint"], "saved")
        self.assertEqual(operations.assess(running[-1], 180, 0)[1], [])

    def test_stop_mid_batch_counts_unprocessed_buffered_lines(self):
        self.source.write_bytes(b"first\nsecond\nthird\nunfinished")
        health = watch.Health(self.source)
        watch.follow(self.source, lambda finding: None, from_start=True, interval=0,
                     stop=lambda: health.checked == 1, health=health)
        report = operations.snapshot(health, "stopped", "off")
        self.assertEqual(report["checked"], 1)
        self.assertEqual(report["partial_bytes"], len(b"unfinished"))
        self.assertEqual(report["bytes_behind"], len(b"second\nthird\n"))

    def test_no_snapshot_by_default(self):
        before = set(self.root.iterdir())
        self.assertEqual(self.follow()[0], 0)
        self.assertEqual(before, set(self.root.iterdir()))
