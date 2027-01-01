# Monitoring a Sarab deployment

Use a batch summary to reconcile an export with its source. Use a watcher status file to monitor a running
service. A quiet interval is meaningful only if the source produced the expected records and Sarab processed them.

## Verify the installation

Run the [installation checks](teams.md#automated-deployment-checks) under the same account that runs the service.

```
sarab doctor --config sarab.toml --format json --strict
```

Resolve failures and review warnings before starting the pilot. Strict mode exits with code 1 for either.
Run the command in text mode on the host for diagnostic details. The offline check cannot establish that
a collector receives or indexes events.

## Reconcile a batch

From the repository root, scan the [20 synthetic events](../integrations/validation/events.jsonl).

```
sarab scan integrations/validation/events.jsonl --format summary --min-records 20
```

With the default checks and no exceptions, expect one complete input, 20 records checked and 14 flagged
records. The scanner can produce multiple findings for one record. To exercise the volume check, repeat
with `--min-records 21`. Expect exit code 2 and `minimum_met` set to `false`.

For a scheduled export, set the minimum from the source manifest. In this example the two files together
must contain at least 10,000 records. Write the summary outside the input directory.

```
sarab scan exports/a.jsonl exports/b.jsonl --format summary --min-records 10000 --fail-on high --out batch-summary.json
```

| Summary fields | Interpretation |
|---|---|
| `inputs`, `complete_inputs` | Compare the number of inputs Sarab selected and read to the number in the manifest. |
| `partial_inputs`, `unreadable_inputs` | Positions in the expanded input list, starting at 1. In the example, `[2]` means the second file. Partial reads retain counts up to the error. |
| `records_checked`, `min_records`, `minimum_met` | The minimum applies across the entire batch. Check for unexpected extra records separately. |
| `flagged_records`, `findings`, `by_severity` | Records with at least one unsuppressed finding, total unsuppressed findings and their severity counts. |
| `allowed_findings` | Findings excluded by the allow file. Review changes to this count with the owners of the exceptions. |
| `fail_on`, `threshold_hit` | The severity policy and whether any finding met it. The default policy is `never`. |

**Check the process exit code first.** Code 0 means the scan completed within policy. Code 1 means the
severity threshold was reached. Code 2 takes precedence for an incomplete scan, an unmet minimum or a
command error. If the summary also reports `threshold_hit: true`, investigate the findings while recovering
the missing data. A missing report or an interrupted run requires investigation.

The summary contains counts and input positions without log text or file paths. Keep standard error
private because it can name affected files. To investigate, rerun the affected inputs locally with
[per-finding output](output.md). Summary mode cannot be combined with `--json`, `--baseline` or `--virustotal`.

## Monitor a live source

Create a restricted working directory for each watcher. Use separate paths for the input log, restart state
and status snapshot. The state file may contain queued messages. Only the monitoring account needs to read
the aggregate snapshot. Protect the watcher's standard output because it carries the findings.

```
sarab watch app.jsonl --state app.state --status-file app.status.json --heartbeat 60
```

A fresh watcher starts at the end of the file. Add `--from-start` to process existing records on the first run.
The watcher replaces the snapshot at startup, after the first poll, periodically and on normal exit.
If Sarab reports progress partway through a batch, it refreshes the counts when that poll finishes.
Backlog includes complete lines already in memory awaiting processing. During recovery from rotated
files the total can be unknown until Sarab returns to the active file.
With a status file and no explicit heartbeat, the update interval is 60 seconds. A positive `--heartbeat`
sets the interval. The value 0 disables periodic updates, which makes the snapshot unsuitable for live checks.
Poll the snapshot from another process and retain samples if you need trends.

```
sarab status app.status.json --max-age 180 --max-backlog 1048576 --format json
```

This example allows a snapshot age of three minutes and up to 1 MiB of unread data. Choose a backlog limit
from the source's measured byte rate and acceptable delay. For a five-minute heartbeat, raise the maximum age
to allow for that interval. Monitor the source's own event count separately. An idle producer can leave
a healthy watcher with zero new lines.

The status command reads the local snapshot. Exit code 0 means the watcher reported a running state and
all checks passed. Code 1 means the snapshot needs attention. Code 2 means the check could not run, for
example because the file is missing or invalid. In JSON mode, inspect `healthy`, `age_seconds`, `issues`
and `snapshot`. Alert separately on a missing result.

The snapshot includes `updated` in UTC, `phase`, source availability, progress counters and delivery totals
for each configured destination. A disabled destination with messages still in the state file also
appears as pending. Verify the intended destination before re-enabling it to drain the queue.
If restart recovery is required, confirm that `checkpoint` reaches `saved`.
An installation without `--state` reports `off` and can still pass the status check.

| Observation | Response |
|---|---|
| Stale snapshot or clock skew | Check the service, host time, status directory permissions and free space. Confirm that the next snapshot advances. |
| Source unavailable or unknown backlog | Verify that the service account can read the current file and the rotated copies. |
| Growing backlog | Compare incoming volume with processing capacity. Recheck after the peak and record how long the queue takes to drain. |
| Failed checkpoint | Restore write access or disk space. Preserve the last usable state and verify the next save before restarting. |
| Unchecked lines or possible gaps | Record the affected interval and reconcile retained files against the source manifest. |
| Pending, lost or rate-limited deliveries | Review [delivery behavior](sinks.md#behaviour). Check receipt at the destination and reconcile missing findings by ID. |

Watcher counters cover one process lifetime. Capture the final snapshot before restarting. A nonzero
`partial_bytes` count represents an unfinished line. Confirm that the producer finishes it before counting
the export as complete. A successful send alone cannot confirm indexing or alert creation.

## Pilot and recovery

1. Choose one approved source and one test destination. Record the build, configuration revision, expected
   volume, peak rate, allowable delay and owner. Keep a copy of the previous build and configuration.
2. Run the same export through both versions. Review changes in flagged records and exceptions with an analyst.
   Include ordinary Arabic text and mixed-language paths. Keep private records on the approved host.
3. In a test environment, rotate the log and restart the watcher with its saved state. Include known events
   before, during and after the restart. Confirm each expected finding ID at the destination and record duplicates.
4. Interrupt the test destination briefly, then restore it. Measure recovery time. Verify that pending deliveries
   drain and that lost and rate-limited counts stay at zero for the planned traffic rate.
5. If a gap remains, pause expansion. Preserve the state file and logs, then rescan the affected interval.
   Compare [finding IDs](output.md#for-the-analyst) before replaying any alerts. For rollback, stop the new
   service, restore the prior build and configuration, and verify state compatibility before starting it.

## Next release checklist

Record the result, date, build and reviewer for each item. Mark checks that need external access as pending
in the [support matrix](support.md) until the operator confirms them.

- [ ] The reference batch has 20 records, 14 flagged records and no partial or unreadable inputs.
- [ ] The volume shortfall returns code 2. An intentional stop and a stale snapshot both trigger monitoring.
- [ ] Every expected test finding reaches the pilot destination across rotation, restart and recovery.
- [ ] At peak load, backlog remains within the agreed limit and drains within the recorded recovery target.
- [ ] The pilot has zero unexplained gaps, unchecked lines or lost deliveries. Analysts have reviewed all
      differences from the prior build.
- [ ] The previous build resumes successfully in a rollback rehearsal. Record the time to restore service.
