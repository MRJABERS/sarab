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

The packs exist for Splunk, Elastic, Microsoft Defender and Sentinel, and IBM QRadar. Test each rule on
your own data before you turn it on: field names differ between companies. Elastic and Wazuh were tested in
labs (see `lab/`); the others were converted and checked against Sarab's own events, not run in the product.

## 4. Watch live logs and check code

- On log servers: `sarab watch /var/log/app.jsonl --config sarab.toml` sends each finding to the SIEM as
  CEF over syslog.
- In repositories: the GitHub Action or the pre-commit hook stops Trojan Source before it is merged.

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
