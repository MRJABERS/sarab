# Output for other programs

`sarab scan LOG --format json`, `csv` and `sarif` are made to be read by other programs, so their names do not change
without warning. Each output carries `schema_version`, now **1.0**.

| Change | New version |
|---|---|
| A new field in JSON, a new column at the end of CSV, a new part in SARIF | 1.1, 1.2 … |
| Something removed, renamed, moved or of another type | 2.0, and it is named in [CHANGELOG.md](../CHANGELOG.md) |

Your program should skip fields it does not know, read CSV by the names in its first row, and stop when the first number
of the version is new. Tests hold these rules: `tests/contracts` has every name and type that 0.8.0 and version 1.0
write, and `tests/test_contract.py` compares them on every change.

## JSON lines

One line for each finding. [finding.schema.json](finding.schema.json) describes every field, as JSON Schema.

- `text` is what the log stores, hidden characters included. Show `real` to people, not `text`.
- `event` holds only what the record says. A field may be missing.
- 0.8.0 wrote the same fields without `schema_version`.

## CSV

The same as a table, with `schema_version` as the last column. Text that could start a spreadsheet formula gets a `'` in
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
