# Changes

## 0.4.0 (29 December 2026)

- `sarab scan` takes folders, wildcards and gzip-compressed or rotated logs (`app.log.2.gz`), and scans
  several files at once (`--jobs`). A final line totals all files.
- Settings files (`--config`): default options for `scan` and `code`, and a team's own regular-expression
  checks with advice and an ATT&CK technique. `sarab code --exclude` skips files such as `*.min.js`.
- `sarab watch`: follows a growing log, survives rotation, and sends each finding to the screen, to a SIEM
  as CEF over syslog, or to a chat webhook (rate-limited). `sarab scan --format cef` for files.
- A pre-commit hook (`sarab-code`). Quality gates on GitHub: ruff with security rules, at least 85% test
  coverage, pip-audit, CodeQL and Dependabot.
- Guides: `docs/teams.md` (rolling Sarab out in a SOC) and `docs/checks.md` (every check with severity,
  ATT&CK and advice, in English and Arabic, made from the code and tested to stay up to date).
- `sarab rules`: Sarab's rules ready-made for Splunk, Elastic (EQL and Lucene), Microsoft Defender XDR and
  Sentinel, and IBM QRadar, built with pySigma and tested against Sarab's tricks and normal events.
- `sarab scan` for pipelines: `--format json|csv|sarif`, `--out`, `--fail-on`, and `-` to read standard input.
  The SARIF output passes the official SARIF 2.1.0 schema.
- Allow files (`--allow`) to silence findings a team has checked, each with a reason, and `--baseline` to start
  one from today's findings. Allowed findings are still counted, and SARIF marks them as dismissed.
- Every finding names its MITRE ATT&CK technique (MITRE ATLAS for hidden messages to AI tools) and says what
  to do next, in English and Arabic, in the terminal, JSON, CSV, SARIF and the web page.
- `sarab code`: checks source code for Trojan Source (CVE-2021-42574), invisible characters, lookalike letters
  (CVE-2021-42694), hidden messages for AI coding assistants and raw terminal codes, with line and column.
- A 16th log check for web addresses that imitate others: punycode names (`xn--...`) are decoded, and a name
  that mixes Latin with Greek or Cyrillic letters, or uses only letters that look Latin, is reported.
  Real Arabic, Russian and Greek names stay quiet.
- `--format html` for `scan` and `code`: one self-contained report page, grouped by check, with advice and
  ATT&CK links. It has no scripts and loads nothing from the internet.
- A Docker image (`Dockerfile`), running as a normal user. Only the package files go in.
- A GitHub Action (`uses: MRJABERS/sarab@main`) that runs `sarab code` and writes SARIF for code scanning.

## 0.3.0 (29 December 2026)

- An Elastic 9.6.0 lab: runs Elastic's own 786 EQL rules on Sarab's events, converts Sarab's rules with
  pySigma and tests Elastic's Apache log reader.
- Two rules now convert to Elastic's EQL and Lucene: the terminal codes rule writes the ESC character
  itself instead of `\x1b`, and the wide web address rule writes `[hH][tT][tT][pP]` instead of `(?i)`.
  Both still match the same tricks and stay quiet on the same normal events.

## 0.2.0 (28 December 2026)

- Renamed from LogMirage to Sarab, and turned into a scanner for real logs: Windows `.evtx`, JSON, CSV and
  plain text.
- 15 checks and 12 Sigma rules for misleading text, built to stay quiet on normal Arabic.
- A web page in English and Arabic.
- A Wazuh 5 lab that repeats the tests in a real SIEM, with Wazuh versions of the 12 rules.
- Needs Python 3.11 or newer. Tested on Windows and Linux.
- Licence changed from MIT to AGPL-3.0.

## First version (27 December 2026)

- First version, as LogMirage: tests whether Arabic and right-to-left text can hide attacks from Sigma rules.
