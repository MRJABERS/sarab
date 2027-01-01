# Output for other programs

`sarab scan LOG --format json`, `csv` and `sarif` are made to be read by other programs, so their names do not change
without warning. Each output carries `schema_version`, now **1.1**.

| Change | New version |
|---|---|
| A new field in JSON, a new column at the end of CSV, a new part in SARIF | 1.1, 1.2 … |
| Something removed, renamed, moved or of another type | 2.0, and it is named in [CHANGELOG.md](../CHANGELOG.md) |

Your program should skip fields it does not know, read CSV by the names in its first row, and stop when the first number
of the version is new. Tests hold these rules: `tests/contracts` has every name and type that 0.8.0 and versions 1.0 and
1.1 write, and `tests/test_contract.py` compares them on every change.

## Operational reports

The [operations guide](operations.md) describes `sarab scan --format summary`, `sarab watch --status-file` and
`sarab status`. Each operational report has its own schema version. The finding schema remains at 1.1.
An incomplete input or a scan below `--min-records` returns exit code 2, including when findings also meet
the severity threshold.

## For the analyst

Every finding in JSON, CSV, SARIF and the HTML report has these since schema 1.1. `sarab scan` in the terminal shows the
id, and so does CEF, as `externalId`.

| Field | What it is |
|---|---|
| `id` | `SF-` and 16 characters. The same finding gets the same id in every scan, also when the file has another name or lines were added above it. Use it to skip findings your ticket system already has |
| `incident` | `SI-` and 16 characters. Everything found in one log record shares it. For `sarab code`: everything in one file |
| `severity_reason` | Why it is high, medium or low, and where the score comes from |
| `evidence` | `stored`: the text with hidden characters as codes. `seen`: what a screen draws. `characters`: their Unicode names. `coded`: the text before Sarab undid codes such as %E2%80%AE |
| `hunt` | Three searches for the same text and the hash of the disguised file, in the last 30 days: `kql` (Defender XDR for programs and files, Sentinel for web fields), `eql` (Elastic) and `spl` (Splunk) |
| `contain`, `verify` | How to stop the damage, and how to make sure. In SARIF they are in the help of the rule |

`todo`, `severity_reason`, `contain` and `verify` also exist in Arabic, with `_ar` at the end.

- Two log records that are the same in every field, also the time, get the same ids.
- From the log, the searches copy only letters, digits, spaces and `_ - %`. Every other character is written as a code, so
  a name such as `x" or 1==1` cannot change the search. Sarab only writes them. It never runs them and sends nothing.
- The word in a search has at most about 80 characters. If your log source stores the text in another form (Wazuh or an
  Apache log with `\xe2` codes), search for that form.
- In Splunk, put your own index in the place of `index=*` before you run it. That is much faster.

## JSON lines

One line for each finding. [finding.schema.json](finding.schema.json) describes every field, as JSON Schema.

- `text` is what the log stores, hidden characters included. Show `real` to people, not `text`.
- `event` holds only what the record says. A field may be missing.
- 0.8.0 wrote the same fields without `schema_version`.

## CSV

The same as a table. New columns come after `schema_version`. Text that could start a spreadsheet formula gets a `'` in
front, and hidden characters are written as codes.

## SARIF 2.1.0

For GitHub code scanning and other tools that read it. `schema_version` is in `runs[0].tool.driver.properties`.
`partialFingerprints` stays the same when lines are added above a finding.

- A finding that your allow file covers has `suppressions`, with your reason. GitHub's page on SARIF does not name that
  property, so allowed findings may appear there as open. `--hide-allowed` leaves them out; the GitHub Action does
  that.
- A finding about the name of a file points to line 1, because GitHub needs a line.
- GitHub takes at most 25,000 findings and 10 MB (packed) in one file. For a very noisy log, fix or allow the biggest
  group first.

## Exit codes

| Code | `sarab scan` and `sarab code` |
|---|---|
| 0 | Done. Nothing as serious as `--fail-on`, or `--fail-on never` (what `sarab scan` does if you do not set it) |
| 1 | Something as serious as `--fail-on`, or worse, was found |
| 2 | Something could not be done: a missing file, a wrong option, a file that is damaged |
| 130 | You stopped it with Ctrl+C |
