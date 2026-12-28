# Sarab سراب

[![Tests](https://github.com/MRJABERS/sarab/actions/workflows/tests.yml/badge.svg)](https://github.com/MRJABERS/sarab/actions/workflows/tests.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Tested in Wazuh 5](https://img.shields.io/badge/tested%20in-Wazuh%205.0.0-informational)](lab/wazuh)

Finds text in security logs that does not mean what it shows. *Sarab* is Arabic for mirage.

A file called `invoice[U+202E]fdp.exe` appears on screen as `invoiceexe.pdf`. A hidden character inside
`mimikatz.exe` looks like nothing, but a rule that searches for the name no longer matches. Sarab finds these
tricks in your logs and shows what is really there. It is built with Arabic in mind, so normal Arabic text
should not set it off.

Everything runs on your own computer. Sarab does not send your logs anywhere.

![Sarab's web page showing two file names that look like PDF documents but are programs](docs/web-en.png)

The page also works in Arabic: [screenshot](docs/web-ar.png).

## Start

**Windows, no commands:** install [Python](https://www.python.org/downloads/) 3.11 or newer, download this
project (green **Code** button, then **Download ZIP**), unzip it, and double-click `start-windows.bat`.

**With commands:**

```
pip install git+https://github.com/MRJABERS/sarab
sarab web
```

The page opens in your browser, in English or Arabic. Drop in a log file, or press **Try an example**.

## Commands

| Command | What it does |
|---|---|
| `sarab web` | opens the web page on this computer |
| `sarab scan FILE` | checks log files: Windows `.evtx`, JSON, CSV or plain text |
| `sarab scan FILE --json` | the same, one JSON object per finding, for other tools |
| `sarab test --sigma FOLDER` | tests the tricks against public Sigma rules and writes a report |
| `sarab export FILE` | writes the made-up events, to load into your own SIEM lab |

Sarab has 15 checks. It also decodes web addresses (`%E2%80%AE`), `\u202e` codes and the hex that Linux
auditd uses.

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

The 12 Sigma rules in [`sarab/rules`](sarab/rules) cover 13 of them. They are experimental: test them on your
own logs first.

## Does a real SIEM catch them?

Tested on 28 December 2026 in [Wazuh](https://wazuh.com) 5.0.0, using its own log readers for Sysmon,
auditd and Apache. The [Wazuh lab](lab/wazuh) lets you repeat every result on your own computer.

| | Result |
|---|---|
| Wazuh's own 636 rules, plain attacks | caught 4 of 15 |
| The same 4 attacks with Sarab's tricks | **all 4 hidden** |
| Wazuh with Sarab's 12 rules added | caught **12 of 15** tricks |
| False alarms on 50 normal events | Wazuh's rules 2, Sarab's rules 1 |

The lab also found that Wazuh cannot read an Apache log line when the visitor's browser name contains a
character Apache writes as `\xhh`: a hidden character, an accented letter, Arabic text or a tab. The line
is left unclassified, so a SQL injection in it is missed. Normal Arabic visitors can cause this too.

## How well was it checked?

- On 321 records from Sigma's real Windows event files, Sarab found the three files that use a reversed name
  and raised no false alarms.
- On 50 made-up normal events in Arabic, Persian, Russian, Greek and other languages, the scanner raised 2
  false alarms and the 12 rules raised 1.
- The rule matcher gave the right answer on all 296 of Sigma's sample events that could be opened.

## Limits

- "Nothing suspicious found" does not mean a log is safe. Sarab only looks for misleading text.
- The tricks, normal events and checks were written by the same person. Real false alarm rates will differ.
- It has been tested in Wazuh 5.0.0 only, with made-up events sent through Wazuh's rule tester, not
  through real agents. Other SIEMs may clean or draw text differently.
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
