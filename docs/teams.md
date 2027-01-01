# Deploying Sarab in a security operations team

Start with a limited pilot. Choose one log source, a named analyst and a reviewer for any changes to the allow file.
Record the Sarab version, source format, expected event volume and rollback procedure before enabling alerts.

## 1. Establish a baseline

Use an approved sample of representative logs. Keep source data, reports and draft exceptions in a restricted
directory outside the project repository. Generate a report before applying any exceptions.

```
sarab scan exports/ --format html --out first-scan.html
```

Review the stored and displayed text for each finding. Record how many events were checked, how many were
skipped and which findings analysts confirmed or dismissed. Include ordinary Arabic names and mixed-language
paths in the review. Record unresolved cases separately.

```
sarab scan exports/ --baseline draft-allow.toml
```

The draft can contain sensitive log values. Review every entry before copying approved exceptions to
`sarab-allow.toml`. Replace the placeholder reason and set `owner` and `expires` for each exception. Store approved rules in a private,
access-controlled repository. Keep credentials, reports and runtime state outside version control.

## 2. Configure the service

```toml
# sarab.toml
[scan]
allow = "sarab-allow.toml"
fail-on = "high"

[watch]
syslog = "tls://siem.example.com:6514"
allow-private = true          # enable only for an internal collector
heartbeat = 300               # report service health every five minutes
state = "/var/lib/sarab/app.state"      # goes on from its place after a restart; one file for each log
```

The allow file under `[scan]` applies to batch scans only. Live monitoring reports findings independently.
Replace the collector hostname and state path with local values. Use one state file per log.

Add checks for local policies, such as internal host names that should never appear in web traffic. See [the README](../README.md#team-settings-and-your-own-checks).

### One file for the company, one for each team

Keep the shared part in one place, and let each team add its own:

```toml
# team/sarab.toml
extends = "../company/sarab.toml"      # the first line. Or a list of files: a later one wins

[scan]
fail-on = "medium"                     # wins over the company's
allow = "team-allow.toml"              # added to the company's
```

- **The team's file wins**, option by option. `allow` and `exclude` are added together. A check with the same id
  replaces the company's.
- **Files are looked for beside the settings file that names them**, then in the folder where you started Sarab.
- **Only files on this computer.** Sarab never downloads settings.
- Options typed on the command line win over all files.

Check it before you use it, for example in the pipeline of the repository that holds these files:

```
sarab config team/sarab.toml
```

It shows every setting and the file it comes from. It stops with code 2 for a wrong key, a wrong value or a file that is
not there, and names the file. It stops with code 1 if an allowed finding has passed its `expires` date. It never prints
the webhook address.

## 3. Add Sarab's rules to the SIEM

```
sarab rules --to splunk --out rules/
```

The packs exist for Splunk, Elastic, Microsoft Defender and Sentinel, IBM QRadar and Palo Alto Cortex. For Sentinel,
Cortex and Fortinet FortiSIEM there are also [packages to import](../integrations). Test each rule on your own data
before enabling alerts. Field names and encodings vary by collector.

The [support matrix](support.md#detection-rules) covers lab results for Elastic, Wazuh and Splunk Enterprise,
and the validation status of the other integrations. Run the [sample events](siem-validation.md) through the
intended ingestion path. Compare the results with the [known limits of the rules](siem.md).

## 4. Watch live logs and check code

- On log servers: `sarab watch /var/log/app.jsonl --config sarab.toml` sends each finding to the SIEM as
  CEF over syslog.
  [Chats, encryption, and how to test your server](sinks.md).
- In repositories, use the GitHub Action or pre-commit hook to flag misleading source text during review.

To keep watching after a restart, run it as a service. An example for Linux with systemd, one service for each log:

```ini
# /etc/systemd/system/sarab-app.service
[Unit]
Description=Sarab watches app.jsonl
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/sarab/bin/sarab watch /var/log/app.jsonl --config /etc/sarab/sarab.toml --state /var/lib/sarab/app.state
DynamicUser=yes
SupplementaryGroups=adm
StateDirectory=sarab
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

`adm` is the group that may read the logs on Debian and Ubuntu; use your own. `--state` makes Sarab go on from its place,
also when the log was rotated while it was down. So keep the last rotated files in the same folder.

**Detect an outage.** In a SIEM, a quiet log and a stopped Sarab look the same. Set `heartbeat = 300` under `[watch]`, and
make one rule in your SIEM: an alarm when no CEF event with the id `heartbeat` came from this machine for 15 minutes. If you
already have a rule that makes an incident of every message from Sarab, leave out this id first (its severity is 0).

**Check the installation** after installing, after an update and before reporting a problem:

```
sarab doctor --config sarab.toml             works offline and sends nothing
sarab doctor --config sarab.toml --online    also connects to the syslog server and the webhook, without sending
```

Run the check under the service account so it sees the same files and permissions as the service. Text output
includes paths and diagnostic messages. The online check tests connectivity. Confirm delivery at the destination
separately using [synthetic events](sinks.md#test-your-own-server).

### Automated deployment checks

```
sarab doctor --config sarab.toml --format json --strict
```

The command writes one JSON object. The report omits diagnostic messages, configuration values and local paths.
Use the text format on the affected host to investigate a warning or failure.

| Field | Meaning |
|---|---|
| `schema_version` | Diagnostic report version, initially `1.0`. Independent of the finding schema. |
| `sarab_version` | Installed Sarab version |
| `online`, `strict` | Whether the corresponding options were requested |
| `passed` | Whether the checks meet the selected exit policy |
| `counts` | Totals for `OK`, `WARN` and `FAIL` |
| `checks` | Each result has a `component` and a `status`. Components can repeat. |

By default, warnings allow exit code 0. Any failure returns 1. With `--strict`, a warning also returns 1.
Treat a missing report or an unexpected exit code as an incomplete check. A passing offline check gives no
evidence of connectivity or delivery.

### Pilot and rollback

1. Keep the previous installation, configuration and rule pack available. Record the last processed event.
2. Enable one log source. Compare findings with analyst decisions and measure delay during peak traffic.
3. Check the heartbeat, pending deliveries, losses and skipped lines after a restart and a log rotation.
4. If events are missing or the backlog keeps growing, pause rollout. Stop the new service, preserve its state
   privately and restore the previous version and configuration. Confirm state compatibility before resuming.
   Reconcile any gap against retained logs and use finding IDs to identify duplicate deliveries.

### Monitoring

For local supervision, see [monitoring and recovery](operations.md). The status file holds aggregate counters.
Use a separate, protected state file for restart recovery and queued messages.

| Message | Meaning |
|---|---|
| `still watching`, `stopped` | The numbers so far. `lines not checked` and `possible gaps` should be 0, and `bytes behind` small |
| `could not be checked` | One line broke a check. Look at it by hand, and please report it without private data |
| `the log cannot be opened` | It is gone, or Sarab may not read it. Nothing is checked until `the log is back` |
| `trying again in ... seconds` | The SIEM or chat does not answer. Up to 1,000 findings for the SIEM and 100 for the chat wait; then the oldest are dropped |
| `findings did not reach` | That many were lost. Scan the log again with `sarab scan` |
| `some lines may not have been checked` | The log was rotated and the old file is gone. Keep more rotated files |
| `could not be written` | The state file has no place to go: a full disk or missing rights. Watching goes on |

## Changes to know before you update

| From | Change | What to do |
|---|---|---|
| 0.7.0 or older | `sarab watch` refuses to send to addresses inside your own network | Add `--allow-private`, or `allow-private = true` |
| 0.7.0 or older | An allow entry that silences much more than one finding is refused | Make it narrower, or add `broad = true` |
| 0.8.0 | JSON, CSV and SARIF have a new field, `schema_version` | Nothing, if your program reads fields by name |
| 0.8.0 | The GitHub Action leaves allowed findings out of its SARIF file | Nothing. For the old way, run `sarab code` without `--hide-allowed` |
| 0.8.0 | New checks and more deceptive file names in `sarab code` | Run it once with `--fail-on never`, and allow what is honest |
| 0.8.0 | The web address rule and all QRadar searches changed | Import the packs again |
| 0.9.0 | An ordinary copy or rename of two Arabic names is no longer reported, only copies that delete | Remove allow entries for `swapped-names` that you no longer need |
| 0.9.0 | Output is schema 1.1: new fields, and new CSV columns at the end | Nothing, if your program reads fields by name |
| 0.9.0 | `sarab watch` writes its numbers every hour on standard error | Nothing. `--heartbeat 0` writes them only at the end |
| 0.9.0 | Chat messages hide passwords, their links do not work, and Teams gets a card | For Teams, use the address of a workflow: [sinks.md](sinks.md) |
| 0.9.0 | A value in a syslog message has at most 4,000 characters | Nothing. A cut value says so |
| 0.9.0 | The Splunk searches are written with codes | Import the pack again |

## Reading a finding

Every finding has the same parts, in every format:

| Part | Meaning |
|---|---|
| severity | high, medium or low; see [the checks](checks.md) |
| where | the line, row, record or column |
| field | the log field, such as `CommandLine` |
| stored text | what is really stored, with hidden characters spelled out like `[U+202E]` |
| what to do | the next step for the analyst |
| technique | the MITRE ATT&CK technique, for your reports |

## Scan and code exit codes

| Code | Meaning |
|---|---|
| 0 | done, and nothing at or above `--fail-on` |
| 1 | something at or above `--fail-on` was found |
| 2 | a file, the settings or the allow file could not be read |
