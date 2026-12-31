# Rolling out Sarab in a team

A plan for a SOC or a security team, in four steps. Each step is useful on its own.

## 1. Look at what you already have

Export a week of logs from the SIEM (JSON lines or CSV are easiest) and scan them:

```
sarab scan exports/ --format html --out first-scan.html
```

Open the report and go through the findings with the advice in each one. Most teams find a few honest
cases, for example an Arabic program name with a number and a right-to-left mark before its ending. Write those in an
allow file, each with the reason:

```
sarab scan exports/ --baseline sarab-allow.toml
```

Then check every entry in `sarab-allow.toml` and replace the placeholder reason with the real one. Add an `owner`, and
an `expires` date if the reason will not last. Until the placeholder is replaced, SARIF shows the finding as "under
review", not as accepted. Keep the file in version control, so every change to it is reviewed.

## 2. Put the settings in one file

```toml
# sarab.toml
[scan]
allow = "sarab-allow.toml"
fail-on = "high"

[watch]
syslog = "10.0.0.5:514"
allow-private = true          # the SIEM is inside our own network
state = "/var/lib/sarab/app.state"      # goes on from its place after a restart; one file for each log
```

Add your own checks for things only your team knows, such as internal host names that should never appear
in web traffic. See [the README](../README.md#team-settings-and-your-own-checks).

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
before you turn it on: field names differ between companies. Elastic and Wazuh were tested in labs (see `lab/`). The
others were checked against Sarab's own events in the same kind of regex engine, not run in the product.
[Check them with test events](siem-validation.md): one paste, and each line says PASS or FAIL.
[What each SIEM loses before its rules run](siem.md).

## 4. Watch live logs and check code

- On log servers: `sarab watch /var/log/app.jsonl --config sarab.toml` sends each finding to the SIEM as
  CEF over syslog.
  [Chats, encryption, and how to test your server](sinks.md).
- In repositories: the GitHub Action or the pre-commit hook stops Trojan Source before it is merged.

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

**Know when it stops.** A quiet log and a broken Sarab look the same in a SIEM. Set `heartbeat = 300` under `[watch]`, and
make one rule in your SIEM: an alarm when no CEF event with the id `heartbeat` came from this machine for 15 minutes. If you
already have a rule that makes an incident of every message from Sarab, leave out this id first (its severity is 0).

**Check it in one go**, after installing, after an update and before you ask for help:

```
sarab doctor --config sarab.toml             works offline and sends nothing
sarab doctor --config sarab.toml --online    also connects to the syslog server and the webhook, without sending
```

Each line says OK, WARN or FAIL: the installed packages, the rules and packs, a test of the scanner, the settings, the allow
files with their end dates, and the state file. It stops with code 1 if something failed. It shows no key and no webhook
address, but it does show file names. Run it as the user that runs Sarab, so it sees the same rights.

What to look at from time to time:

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

## Exit codes, for scripts

| Code | Meaning |
|---|---|
| 0 | done, and nothing at or above `--fail-on` |
| 1 | something at or above `--fail-on` was found |
| 2 | a file, the settings or the allow file could not be read |
