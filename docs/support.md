# Ready for production? What was tested, and where

Four levels, from strong to weak:

- **Real**: run in the real product, in a lab or on GitHub. The lab logs are made up.
- **Stand-in**: run from end to end, against a small test server that behaves like the product.
- **Checked**: the text and patterns were checked with the same kind of engine or the maker's own parser. Never run in the
  product.
- **Not yet**: nobody has tried it.

## Sarab itself

| Part | Level | Where |
|---|---|---|
| `sarab scan`, `watch`, `code`, `doctor` on Linux and Windows | Real | every change, Python 3.11, 3.14 and 3.15 on GitHub |
| macOS | Not yet | it should work: all packages exist for it |
| The page in a browser | Real | Chrome or Edge. Firefox and Safari: not yet |
| Windows app | Real | built and started on every change. **Not signed**: [signing.md](signing.md) |
| Print to PDF from the page | Checked | Chrome's own PDF maker. The Windows print window: not yet |
| Docker image | Real | read-only, without network, as a normal user |
| Reading `.evtx`, JSON, CSV, text | Real | 2,103,546 records from public collections, mostly English |
| **Real Arabic logs from a company** | **Not yet** | all Arabic events so far are made up |

## Rules in a SIEM

| Product | Rules | Level | What is left |
|---|---|---|---|
| Elastic Security 9.6.0 | 14 of 14 | Real: searches, imported rules and their alerts | your own log sources |
| Wazuh 5.0.0 | 14 of 14 | Real, on 29 December 2026 | your own log sources |
| Microsoft Defender XDR | 12 of 14 | Checked: Kusto parser and RE2 | a run in the product |
| Microsoft Sentinel | 12, 10 or 2, by log source | Checked: Kusto parser and RE2 | a run in the product, and the Azure template |
| Splunk | 14 of 14 | Checked: PCRE | a run in the product |
| IBM QRadar | 14 of 14 | Checked: Java's regex | a run in the product: properties, and how `MATCHES` works |
| Palo Alto Cortex | 12 of 14 | Checked: RE2, and field names in the API reference | a run in the product, and how `~=` works |
| Fortinet FortiSIEM | 10 of 14 | Checked: only the parser's pattern | a run in the product |

[siem-validation.md](siem-validation.md) checks any of them in about 5 minutes. If you do it, please
[tell me the result](https://github.com/MRJABERS/sarab/issues), and the table gets better.

## Sending findings

| Way | Level |
|---|---|
| Syslog over UDP, TCP and TLS | Stand-in |
| Slack, Teams | Stand-in |
| A real SIEM over TLS, a real chat, a company proxy | Not yet |
| VirusTotal | Real, with a free key, on 30 December 2026 |

[sinks.md](sinks.md) says how to test your own server.

## What stays the same

- **Versions:** fixes come in the newest version only. There is one person behind Sarab, and no promised time to answer.
- **Until 2.0.0** these keep working: the commands and options in the README, the exit codes, the ids of the checks, and the
  fields of [finding.schema.json](finding.schema.json). New fields and new checks can be added.
- Ids of findings (`SF-`) stay the same as long as the text, the field and the check are the same.

## Python versions

| Version | Where |
|---|---|
| 3.11 | the oldest that works; tested on every change |
| 3.12 | the Docker image, the Windows app, the GitHub Action and the locked packages |
| 3.14, 3.15 | tested on every change |

**The plan for 3.15 in Docker** ([pull request 9](https://github.com/MRJABERS/sarab/pull/9), made by Dependabot). It is not a
part of 1.0.0:

- What speaks for it: every locked package works on 3.15, and the pull request's own checks passed.
- What those checks did not see: they never ran Sarab's tests on 3.15. When 1.0.0 began to, one failed. Python 3.15 reads
  `.gz` files in a new way that went around Sarab's limit for gzip bombs. That is fixed in 1.0.0, so **do not merge pull
  request 9 into an older version**.
- Why it still waits: the locked packages are chosen for Python 3.12 (`PYTHON` in `tools/lock.py`). The image, the app and the
  Action should all change together, or a bug could show in only one of them.
- Next, in one change after 1.0.0: set `PYTHON` to 3.15, run `python tools/lock.py`, change the version in the Dockerfile,
  `action.yml` and the workflows, build the Windows app twice and compare, run `tools/benchmark.py` against 1.0.0, then
  close pull request 9 as done by that change.
- Go back to 3.12 if a package has no file for 3.15 on one system, or if reading gets more than 10% slower.
- No hurry: Python 3.12 gets security fixes until October 2028.
