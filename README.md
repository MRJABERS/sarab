# Sarab سراب

[![Tests](https://github.com/MRJABERS/sarab/actions/workflows/tests.yml/badge.svg)](https://github.com/MRJABERS/sarab/actions/workflows/tests.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Tested in Wazuh 5](https://img.shields.io/badge/tested%20in-Wazuh%205.0.0-informational)](lab/wazuh)
[![Tested in Elastic 9](https://img.shields.io/badge/tested%20in-Elastic%209.6.0-informational)](lab/elastic)

Sarab (سراب, Arabic for "mirage") detects misleading Unicode in security logs and source code. It shows analysts
how the stored text differs from what appears on screen, with guidance in English and Arabic.

For example, a file stored as `invoice[U+202E]fdp.exe` can appear as `invoiceexe.pdf`. Sarab identifies the
direction override and shows the actual extension. Its checks account for ordinary right-to-left text in Arabic logs.

Everything runs on your own computer. Sarab sends nothing anywhere unless you ask: it can look up a file's hash on
VirusTotal, and `sarab watch` can send its findings to a server or chat that you name.

**What you get**

- **19 log checks** for Windows `.evtx`, JSON, CSV and plain text, including lookalike web addresses (`xn--`).
- **A source code check** for Trojan Source (CVE-2021-42574) and hidden messages to AI assistants, with a GitHub Action
  for pull requests.
- **Packages for your SIEM**: [Microsoft Sentinel, Palo Alto Cortex and Fortinet FortiSIEM](integrations), and rules
  for Splunk, Elastic, Defender and QRadar.
- **Advice in every finding**: what to do next and the MITRE ATT&CK technique, in English and Arabic.
- **Output for pipelines and people**: SARIF, JSON, CSV, an HTML report, exit codes, and allow files.
- **Lab validation** covers Wazuh 5, Elastic 9 and Splunk Enterprise 10.9.0. See the [support matrix](docs/support.md).

![Sarab's web page showing two file names that look like PDF documents but are programs](docs/web-en.png)

The page also works in Arabic: [screenshot](docs/web-ar.png).

**Guides:** [deployment](docs/teams.md) · [monitoring and recovery](docs/operations.md) · [every check, with advice](docs/checks.md) ·
[rules in your SIEM](docs/siem.md) · [test results](docs/benchmarks.md)

## Start

**Try it now, in your browser:** [mrjabers.github.io/sarab](https://mrjabers.github.io/sarab/#example). Sarab runs inside the
page, and your log is not sent anywhere. It reads everything except `.evtx` files.

**Windows app, nothing to install:** download `sarab-…-windows.zip` from the
[latest release](https://github.com/MRJABERS/sarab/releases/latest), unzip it, and double-click `sarab.exe`. Windows may
warn that the publisher is unknown, because the app is [not signed yet](docs/signing.md). You can compare the
download with the SHA-256 next to it. From 0.9.0 on, each release also has a list of everything inside the app
(`.cdx.json`, an SBOM in the CycloneDX format), made from locked versions.

**With commands**, on any system with [Python](https://www.python.org/downloads/) 3.11 or newer:

```
pip install git+https://github.com/MRJABERS/sarab
sarab web
```

The page opens in your browser, in English or Arabic. Drop in a log file, paste a few lines, or press
**Try an example**. `sarab web --window` opens it as an app window instead.

Or with Docker, without installing Python:

```
docker build -t sarab https://github.com/MRJABERS/sarab.git
docker run --rm -v "$PWD:/data" sarab scan logs.jsonl --format html --out report.html
```

## Commands

| Command | What it does |
|---|---|
| `sarab web` | opens the web page on this computer |
| `sarab scan FILE` | checks log files: Windows `.evtx`, JSON, CSV or plain text |
| `sarab scan /var/log/app` | checks a whole folder, `.gz` and rotated logs too, several files at once |
| `sarab scan FILE --format html --out report.html` | a report page to share: no scripts, works offline |
| `sarab scan FILE --format summary --min-records 1000` | compares the batch with an expected minimum and reports counts without log text |
| `sarab scan FILE --format json` | the same for other tools: `json`, `csv` or `sarif` |
| `sarab scan - --fail-on high` | reads standard input; exit code 1 if anything high is found |
| `sarab scan FILE --allow sarab-allow.toml` | leaves out findings you checked and allowed |
| `sarab scan FILE --virustotal` | also asks VirusTotal about the disguised files, by hash |
| `sarab watch FILE` | follows a growing log and reports findings as they happen |
| `sarab watch FILE --status-file watcher.json` | writes a local health snapshot for a monitoring service |
| `sarab status watcher.json --max-age 180` | detects stale snapshots, gaps and delivery problems |
| `sarab code FOLDER` | checks source code for Trojan Source, hidden messages and fake names |
| `sarab test --sigma FOLDER` | tests the tricks against public Sigma rules and writes a report |
| `sarab export FILE` | writes the made-up events, to load into your own SIEM lab |
| `sarab rules --to SIEM` | Sarab's rules, ready for your SIEM (see below) |
| `sarab config FILE` | checks a settings file and its allow files, and shows where each setting comes from |
| `sarab doctor` | checks the installation, rules and configuration offline |
| `sarab doctor --format json --strict` | returns a [deployment summary](docs/teams.md#automated-deployment-checks) and exits with code 1 on warnings or failures |

Sarab has 19 log checks. They do not only look for tricks somebody listed. Sarab works out what each unusual
word *looks like*, using Unicode's own list of lookalike characters and the characters Windows turns into normal
ones, and asks whether it pretends to be something else:

| In the log | Sarab says |
|---|---|
| `mímikatz`, `𝗆imikatz`, `mimi漢katz` | looks like mimikatz |
| `svch0st.exe`, `srnss.exe`, `scvhost.exe` | looks like svchost, smss, svchost |
| `evil․com` (the dot is U+2024) | a sign that looks like a dot |

One check finds web addresses that imitate others, such as
`xn--80ak6aa92e.com`, which a browser shows as аррӏе.com in Cyrillic letters. Sarab also decodes web
addresses (`%E2%80%AE`), `\u202e` codes and the hex that Linux auditd uses.

Every finding has a score from 0 to 100 that says how sure Sarab is, and why. If the text was coded, it also shows each
step from the stored text to what it means.

Every finding says what to do next and names its [MITRE ATT&CK](https://attack.mitre.org) technique, such as
T1036.002 Right-to-Left Override, in English and Arabic.

## Use it in a pipeline

```
sarab scan logs/*.jsonl --format sarif --out sarab.sarif --fail-on high
some-tool | sarab scan - --format json
```

- `--format json` writes one JSON object per finding, `csv` a table, and `sarif` the standard format that
  GitHub code scanning and many security dashboards read.
- `--fail-on high` (or `medium`, `low`) makes Sarab exit with code 1 when it finds something that serious,
  so a pipeline can stop. Exit code 2 means a file could not be read.
- In every format, hidden and terminal characters are written as visible codes like `[U+202E]`, and CSV
  cells cannot start a spreadsheet formula.

## File hashes and VirusTotal

If the log has the hash of a file, Sarab shows it in the finding, with a link to the file's page on
[VirusTotal](https://www.virustotal.com). Making the link sends nothing. Sysmon logs hashes when a program starts or a
library loads; the Windows Security log does not.

**A hash belongs to one file, and not always the disguised one.** When `cmd.exe` starts a disguised program, Sysmon
gives the hash of `cmd.exe`. Sarab says so, because a clean result for `cmd.exe` says nothing about the other file.

To get the result inside Sarab, use your own VirusTotal key:

- **In the app or `sarab web`:** press **Check on VirusTotal** and paste the key. Sarab forgets it when it stops.
- **With commands:** set the `VT_API_KEY` environment variable, then run `sarab scan FILE --virustotal`. It asks about
  each disguised file, and about hashes the log gives without a file name.

Sarab sends only the hash, never the log, the file or its name, and only when you ask. A free key allows 4 questions a
minute and 500 a day, and VirusTotal
[does not allow it](https://docs.virustotal.com/reference/public-vs-premium-api) in commercial products or business
workflows: a company needs its own agreement with VirusTotal. "No engine calls it malicious" and "unknown file" do not
prove that a file is safe. The app and `sarab web` remember an answer for an hour, in memory only. If VirusTotal is busy or
your limit is reached, Sarab waits and tries again, and without internet you still get every finding.

## Check source code

The same tricks work on code. In a **Trojan Source** attack (CVE-2021-42574), a direction character makes a
line display in a different order from how it runs, so a reviewer approves code that does something else.

```
sarab code src/                       every text file, skipping .git, node_modules and similar
sarab code --since origin/main        only the lines added since your branch left main
git diff | sarab code --diff -        only the lines a patch adds
sarab code . --format sarif --out sarab.sarif --fail-on high
```

It finds:

- **Direction controls** that reorder a line, and **invisible characters** in names and strings.
- **Hidden messages** that people cannot see but AI coding assistants read. Sarab shows what they say, also when the
  characters are written as `\u` codes in JSON, YAML or TOML.
- **Instructions in the hidden parts of a page**, such as a Markdown comment or white text that says "ignore the previous
  instructions". In a normal code comment this is only "low", because people can read it.
- **Lookalike names** (CVE-2021-42694), and styled letters that Python runs as normal ones.
- **File names** that are not what they look like, such as `invoice.pdf.exe`, and raw terminal codes.

A lookalike in a file that decides how the project is built, or who gets in, counts as "high". Persian and Hindi words,
emoji, and Arabic text with its own marks are left alone. `--since` also reads files that a change tries to hide from
`git diff`.

### On every pull request

```yaml
name: sarab
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  sarab:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0         # needed for base
      - uses: MRJABERS/sarab@v1.0.0
        with:
          base: origin/${{ github.base_ref }}      # only what the pull request adds; leave it out to check everything
          fail-on: high                            # or medium, low, never
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: sarab.sarif
```

The last step puts the findings in the repository's Security tab, with the line marked in the pull request. The job ends
with code 0 if nothing is as serious as `fail-on`, 1 if something is, and 2 if the check could not run. Sarab and its
packages are installed in their own folder, with fixed versions and hashes.

Or before every commit, with [pre-commit](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/MRJABERS/sarab
    rev: v1.0.0
    hooks:
      - id: sarab-code
```

## Export a report

- **PDF:** in the app or on the web page, press **Export report as PDF**. Choose the title, who prepared it, a full or
  short report, and which severities to include, then pick "Save as PDF" in the print window. There is no PDF option in
  the commands yet.
- **HTML:** `sarab scan FILE --format html --out report.html` writes one page that opens anywhere, without scripts.

## Silence what you have checked

Some findings are honest: an Arabic program name can really have a number and a right-to-left mark before its ending.
Write those in an allow file, with the reason, and Sarab stops reporting them. It still counts them, and SARIF shows
them as dismissed with your reason.

```toml
[[allow]]
check = "direction-in-program"
text = "تثبيت الطابعة 2"
reason = "Our Arabic printer installer, checked on 29 Dec 2026"
```

```
sarab scan logs.jsonl --allow sarab-allow.toml
sarab scan logs.jsonl --baseline sarab-allow.toml     starts a file with every finding you have today
```

An entry can match on `check`, `text`, `field`, `file` and `where`; `field` and `file` take `*` and `?`.
Two more lines are optional: `owner = "IT desktop team"`, and `expires = 2027-06-30`. Sarab warns two weeks before that
day, and reports the finding again after it. An entry that would silence much more than one finding, such as a whole check
or every `.jsonl` file, is refused unless it also says `broad = true`.
Sarab only reads an allow file when you name it, so nobody can silence it by dropping a file in a folder.

## Watch a live log

```
sarab watch /var/log/nginx/access.log
sarab watch app.jsonl --syslog 10.0.0.5:514 --allow-private     also sends each finding to your SIEM as CEF
sarab watch app.jsonl --syslog tls://siem.example.com:6514      the same, encrypted
sarab watch app.jsonl --syslog tcp://10.0.0.5:601 --allow-private   over TCP, only inside your own network
sarab watch app.jsonl --webhook https://hooks.slack.com/services/...
sarab watch app.jsonl --state app.state      after a restart, goes on where it stopped
```

Sarab follows the file like `tail -f` and reports each finding as soon as the line is written. It keeps
going when the log is replaced, emptied, or emptied and filled again. `--syslog` sends CEF (Common Event Format, read by
ArcSight, QRadar and most SIEMs); `--webhook` posts a short message to Slack, Teams or any chat that takes
`{"text": ...}`, at most 20 a minute. `sarab scan --format cef` writes the same CEF lines for files.

- **Where it may send:** addresses inside your own network need `--allow-private`, so a wrong setting cannot reach
  internal machines. Cloud metadata and link-local addresses are always refused, and redirects are not followed.
- **In a chat**, passwords and keys are hidden, links do not work, and Teams gets a card. [All rules, and how to test
  your own server](docs/sinks.md).
- **Encryption:** nothing goes over the internet without TLS, and the certificate is always checked.
- **If the other side is down:** Sarab waits 1, 2, 4... seconds and tries again, and says at the end what did not arrive.
  Error messages never show the webhook address, because it is a secret. Plain syslog (UDP) gives no sign that a message
  arrived, and with TCP the last message can be lost when the server crashes.
- **Is it still working?** Every hour, and at the end, Sarab writes its numbers: lines checked, lines not checked, bytes
  behind, what was sent, what waits and what was lost. A log that cannot be opened for a minute is named too.
  `--heartbeat 300` makes it every 5 minutes and also sends it to `--syslog`, so your SIEM can warn you when it stops.
- **After a restart:** with `--state FILE` no line is skipped, also when the log was rotated in between (`app.log.1`,
  `app.log.2.gz`, `app.log-20261230`), as long as the old file is still in the same folder. If it is gone, Sarab says so.
  Give each log its own state file. It holds a place and two fingerprints, and the findings that wait for your SIEM. If
  Sarab is killed in the moment between sending and saving, that one finding can be sent twice.

### Monitor delivery and scan coverage

A quiet log and an interrupted scan can both produce an empty findings file. For scheduled batches,
`--format summary` reports how many inputs completed, how many records were checked and how many were flagged.
Use `--min-records` when the source provides an expected volume. For live sources, the watcher can publish
local status without sending data to a collector.

```
sarab watch app.jsonl --state app.state --status-file app.status.json
```

From a second terminal, check for an interruption or a backlog over 1 MiB.

```
sarab status app.status.json --max-age 180 --max-backlog 1048576 --format json
```

Keep the status file separate from the restart state. The [operations guide](docs/operations.md) covers
alert thresholds, pilot criteria and recovery.

## Team settings and your own checks

Keep a team's options in one file, and add checks of your own, such as Tor addresses or internal host names:

```toml
[scan]
fail-on = "high"
allow = "sarab-allow.toml"

[code]
exclude = ["tests/fixtures/*", "*.min.js"]

[[check]]
id = "tor-address"
severity = "medium"
title = "Tor hidden service address"
why = "Traffic to .onion addresses goes through Tor and is hard to trace."
pattern = '[a-z2-7]{56}\.onion\b'
todo = "Find which machine made the request and why it uses Tor."
technique = "T1090.003"
```

```
sarab scan logs/ --config sarab.toml
```

Options typed on the command line win over the file. Your checks appear in every output, SARIF included,
and allow files can name them. They are regular expressions run on every value, so keep them simple.

A team can start from the settings of the whole company, on the first line of its own file:

```toml
extends = "../company/sarab.toml"
```

The team's file wins. Only `allow` and `exclude` are added together, so the company's allow file still counts.
`sarab config sarab.toml` checks everything and shows where each setting comes from. It stops with code 2 if something is
wrong, and with code 1 if an allowed finding has passed its `expires` date. More in [docs/teams.md](docs/teams.md).

## How Sarab is checked

Every change runs on GitHub before it is merged:

- the rule packs, built again and compared, so they cannot fall behind the rules. Every query is checked for its form and
  run on tricks and harmless events in its product's kind of regex engine; the Elastic ones in the real Elasticsearch;
- the tests on Windows and Linux, with the oldest and newest Python Sarab supports, and at least 85% of the
  code covered by tests;
- `ruff` for mistakes and security problems in the code, CodeQL for deeper security analysis, and
  `pip-audit` for known vulnerabilities in the packages Sarab uses;
- the speed and memory, against the last release;
- Sarab's own code check on its own code, the GitHub Action, the Docker image, the Windows app, and both pages in a real
  browser.

[The threat model](docs/threat-model.md) says what Sarab protects against, its limits, and what is left to you.

GitHub workflows pin actions to commit hashes. The Windows build, Docker image and GitHub Action install dependencies
from lock files with package hashes. Dependabot checks for updates weekly.

## Use the rules in your SIEM

[integrations](integrations) has a page for each SIEM: what you need, how to install the rules, and how to undo it.
[Check your SIEM with test events](docs/siem-validation.md): one paste, and each line says PASS or FAIL.

Sarab's 14 Sigma rules come ready-made for the main SIEMs, so you do not need a converter:

```
sarab rules                       lists the packs
sarab rules --to splunk           prints the Splunk searches
sarab rules --to defender --out rules/   one file per rule
```

| Pack | For | Rules |
|---|---|---|
| `splunk` | Splunk SPL: Sysmon fields, web rules on CIM fields | 14 of 14 |
| `elastic-eql` | Elastic Security EQL, ECS fields | 14 of 14 |
| `elastic-lucene` | Kibana search, ECS fields | 14 of 14 |
| `defender` | Microsoft Defender XDR and Sentinel KQL (DeviceProcessEvents) | 12 of 14 |
| `sentinel-web` | Microsoft Sentinel KQL on web logs (ASIM) | the 2 web rules |
| `qradar` | IBM QRadar AQL | 14 of 14 |
| `cortex` | Palo Alto Cortex XQL (process events) | 12 of 14 |

The two web rules use Sentinel web logs. The [Elastic lab](lab/elastic) recorded matches for all 15 examples and
4,535 variants. In Splunk Enterprise 10.9.0, all 20 validation events produced the expected results after mapping two
web fields for live search. All 14 saved searches raised their expected alerts.

For Defender, Sentinel, QRadar, Cortex and FortiSIEM, the [support matrix](docs/support.md#detection-rules) lists the
parser or pattern checks completed so far. Validate field mappings in your environment before enabling alerts.

On the same 440 synthetic examples, the SIEM rules detected 146 cases and the scanner detected 437.
[How the packs are tested, and what they miss](docs/siem.md). They are built with
[`tools/build_rule_packs.py`](tools/build_rule_packs.py).

## Do public detection rules catch these tricks?

Tested on 27 December 2026 against 1,533 Windows, Linux and web rules from
[SigmaHQ](https://github.com/SigmaHQ/sigma) (commit `7e5653f`). Each trick was compared with the same action
written plainly.

| Trick | Rules that catch it plain | With the trick |
|---|---|---|
| Arabic direction marks: `.exe` looks like `.pdf` | 1 | **0** |
| Hidden joiner in a tool name | 1 | **0** |
| Arabic digit used as a letter | 6 | **0** |
| Arabic stretch mark in a tool name | 1 | **0** |
| File ending pushed out of view | 2 | **0** |
| Wide digits in an address | 1 | **0** |
| Hidden character in a web visitor's name | 1 | **0** |
| Reversed file name (well known) | 1 | 1 |
| Cyrillic lookalike letter (well known) | 2 | 1 |
| Long dash in PowerShell | 2 | 2 |
| Command that erases itself on screen | 0 | 1 |
| Swapped Arabic folder names | 0 | 0 |
| Port number in Arabic digits | 0 | 0 |
| Arabic direction marks on Linux | 0 | 0 |
| Reversed name inside a web address | 0 | 0 |

So 7 of the 15 tricks hid an attack completely. Sarab's scanner notices all 15.

The 14 Sigma rules in [`sarab/rules`](sarab/rules) cover all 15. They are experimental: test them on your
own logs first.

## Does a real SIEM catch them?

Tested in two SIEMs on 28 and 29 December 2026. The [Wazuh lab](lab/wazuh) and the
[Elastic lab](lab/elastic) let you repeat every result on your own computer.

| | [Wazuh](https://wazuh.com) 5.0.0 | [Elastic](https://www.elastic.co) 9.6.0 |
|---|---|---|
| The SIEM's own rules, plain attacks | caught 4 of 15 | caught 4 of 15 |
| The same attacks with Sarab's tricks | **all 4 hidden** | **3 of 4 hidden** |
| With Sarab's 14 rules added | caught **15 of 15** tricks (one needs Sarab's log decoder) | caught **15 of 15** tricks |
| Other variants of the tricks | caught **300 of 300** | caught **4,535 of 4,535** |
| False alarms on normal events | own rules 2 of 50, Sarab's 1 of 51 | own rules 1 of 50, Sarab's 1 of 51 |

Wazuh was tested with its own rules (636) and log readers for Sysmon, auditd and Apache. Elastic was
tested with its 786 EQL rules for Windows, Linux and all systems, and Sarab's rules converted with
pySigma. Elastic has its own rule for the reversed-name character, so that one trick was caught there.

The lab also found that Wazuh cannot read an Apache log line when the visitor's browser name contains a
character Apache writes as `\xhh`: a hidden character, an accented letter, Arabic text or a tab. The line
is left unclassified, so a SQL injection in it is missed. Normal Arabic visitors can cause this too. The lab
has a small [decoder](lab/wazuh/decoders.py) that reads these lines.
Elastic reads those lines, but keeps the hidden character as the text `\xe2\x80\x8c`, so Sarab's rule looks
for that text too.

## How well was it checked?

One example of each trick proves little: Sarab once passed all 15 and still missed 280 of 4,535 variants. So:

- **4,535 variants of the 15 tricks** (other tools, characters, positions, file endings), each in 4 log forms:
  the rules catch all of them, and the scanner notices all 18,140.
- **1,746 made-up harmless events** in 11 languages, in the same 4 forms: no false alarms from either.
- **2,103,546 real records** (5.4 GB) from two public collections recorded in attack labs,
  [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) and
  [Security-Datasets](https://github.com/OTRF/Security-Datasets): no false alarms, and tricks from three real attacks: a
  reversed file name, a false `C:\Windows \System32` folder, and wide dots (`/%uff0e%uff0e/`) in a web address. The first
  run, with an older version, had 147 false alarms, and they were fixed, so this is not a blind test. Another 20 files
  could not be read, because antivirus blocked them.
- **Damaged and hostile input:** random text, broken files, cut-off archives and lines made to be slow, on
  every test run. This found real mistakes, now fixed: one zero byte used to hide a whole log.

Those tricks and variants were still chosen by Sarab's author. So version 0.5.0 was also tested with characters
nobody chose:

| Test | Version 0.4.0 | Now |
|---|---|---|
| Each of 149,123 Unicode characters, hidden inside `powershell` | not measured | all caught |
| Each of 2,218 invisible characters, marks and spaces, inside `mimikatz` | 41 | all caught |
| Each of 998 characters that software treats as a normal letter, inside `mimikatz` | 62 | all caught |
| Each of 18 unusual spaces, in `net user` | 0 | all caught |
| False alarms on 77,503 real words and dates from 889 language settings of Windows | not measured | 1 |

Two later exams used tricks of other kinds. First scores, before anything was fixed: 332 of 440 and 304 of 480. Now: 437
and 449. On 2,016 harmless Arabic, Persian and Urdu events there is no false alarm, and none on 20,000 more (0.9.0 had 191).
These events are made up: [all results](docs/benchmarks.md).

You can repeat it: `python tools/variants.py`, `python tools/holdout.py`, `python tools/holdout2.py`,
`python tools/benign.py`, `python tools/corpus.py`, `python tools/harmless_words.py` (Windows), and
`python -m unittest tests.test_disguise tests.test_robust`.

Smaller checks from earlier versions:

- On 321 records from Sigma's real Windows event files, Sarab found the three files that use a reversed name
  and raised no false alarms.
- On 51 harder normal events, chosen because they look close to a trick, the scanner and the rules raise
  1 false alarm each.
- The rule matcher gave the right answer on all 296 of Sigma's sample events that could be opened.

### Production readiness

| | Verified in the product | Not yet confirmed |
|---|---|---|
| Rules | Elastic 9.6.0, Wazuh 5.0.0, Splunk 10.9.0 | QRadar, Defender, Sentinel, Cortex, FortiSIEM |
| Integrations | VirusTotal | syslog, Slack and Teams (tested with local servers only) |
| Logs | public attack datasets, mostly English | Arabic logs from a production environment |
| Platforms | Windows, Linux, Docker, Chrome, Edge | macOS, Firefox, Safari |

See [production readiness and support](docs/support.md) for the full matrix.

## Limits

- "Nothing suspicious found" does not mean a log is safe. Sarab only looks for misleading text.
- No tool catches every trick. "Any character" above is about names Sarab knows (about 100 programs that attackers
  use or imitate). In a word it does not know, it finds characters that are invisible or look like normal ones, but
  an accent (`invòice`) is seen as normal writing. If you find a trick that gets through, please open an issue.
- Sarab does not look at commands hidden with ordinary letters and signs, such as `m^imi^katz` or a renamed program. It
  reads base64 after `powershell -enc`, `FromBase64String` and `base64 -d`, but only to look for misleading text in it.
  Your SIEM or antivirus needs its own rules for the rest.
- The rules for SIEMs know fewer characters than the scanner, because a SIEM rule cannot work out what a word looks
  like. For broader coverage, run `sarab scan` or `sarab watch` and send the findings to your SIEM.
- The real logs above are mostly in English, so they say little about false alarms on real Arabic logs.
- Swapped folder names only count in a command that deletes files: `robocopy /MIR`, `rsync --delete`, `rclone sync` and
  similar (in the rules, only `robocopy`). An ordinary copy, move or rename between two Arabic names looks the same on
  screen but is normal, so Sarab says nothing about it.
- Wazuh, Elastic and Splunk Enterprise results come from controlled lab runs. Agents and collectors can change
  text during ingestion. [Verify the full path](docs/siem-validation.md) for each production log source.
- The hidden name tricks only beat checks on the name. With Mimikatz's usual commands typed after it, the
  public rule still matches.
- The wide digits trick depends on the program and on Windows language settings.

## Tests

```
python -m unittest discover tests
```

## Contributing

Bug reports, new tricks and false alarms on real logs are all welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Use it responsibly

Use this to test and improve detections on systems you own or have permission to test. The events are made
up. Sarab contains no malware and runs none of the commands it shows.

## License

Copyright (C) 2026 MRJABERS. [AGPL-3.0](LICENSE): you may use, change and share it, but you must keep the
copyright notice, and share your source code under the same license if you share a changed version or run it
as an online service. Sigma's own rules are not included here.
