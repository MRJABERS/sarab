# Changes

## Unreleased

- Added aggregate scan reports and a minimum record count for scheduled batches. Reports distinguish partial reads,
  unreadable inputs and records with multiple findings.
- Added local health snapshots for continuous monitoring. The new status command checks freshness, backlog,
  checkpoint errors and delivery counters without accessing the source log.
- Added JSON summaries for deployment checks and an optional strict mode that fails on warnings.
- The installation check now reports missing, incomplete and unreadable rule packs and continues with the other checks.
- Updated the team rollout guide and clarified the scope of Splunk Enterprise validation.

## 1.0.0 (31 December 2026)

**Detection**

- `swapped-names` now covers only copies that delete files: `robocopy /MIR`, `/PURGE`, `/MOV` and `/MOVE`, `rsync --delete`
  and `--remove-source-files`, `rclone sync` and `move`. The 191 false alarms on 20,000 harmless events are gone.
  **Ordinary copies, moves and renames of two Arabic names are no longer reported.**
- Text, CSV and JSON lines are read 1.4 to 1.7 times as fast as in 0.8.0. 0.9.0 was slower than 0.8.0.

**Findings** ([docs/output.md](docs/output.md), schema 1.1)

- Each finding has a stable id, and an incident id shared by all findings in one record.
- Findings explain their severity, compare the stored text with the displayed text, and include containment and verification
  steps in English and Arabic.
- Hunting queries in KQL, EQL and SPL. Text from the log is encoded, so it cannot change a query.
- Fixed: the page, the PDF and the HTML report could draw the parts of an Arabic path or file name in the wrong order, such as
  the ending before the name. They now follow the stored order.
- CSV: a formula after a space or a full-width sign is now neutralised as well.

**Monitoring** ([docs/teams.md](docs/teams.md))

- `sarab watch` reports its status every hour and at exit: lines checked and skipped, findings, backlog, rotations and
  delivery per server. `--heartbeat SECONDS` changes the interval and sends a CEF `heartbeat` event to `--syslog`.
- Unreadable logs, failed lines, incomplete last lines and chat messages over the limit are now reported and counted.
- Fixed: after a rotation, `sarab watch` could mistake an older file with the same beginning for the current one and report
  its findings again.
- `sarab doctor` checks dependencies, rules, settings, allow files and the state file. It works offline; `--online` also
  tests the configured servers.

**Sending findings** ([docs/sinks.md](docs/sinks.md))

- Microsoft Teams receives an adaptive card, the format its workflows expect. `--webhook-format teams` selects it for
  addresses Sarab does not recognise.
- Chat messages mask passwords and keys, contain no active links, and end with the finding id.
- Truncated text states how much was removed. Values in syslog messages are limited to 4,000 characters.
- `python tools/check_sinks.py` tests every channel end to end on the local computer.

**SIEM integrations** ([integrations](integrations))

- [Validation guide](docs/siem-validation.md) with 20 harmless test events and a pass or fail query for each product. Verified
  in Elastic and Splunk; the other products are awaiting confirmation.
- New: Elastic detection rules for import, a Splunk app, and a combined query for Defender custom detections. All are
  disabled by default. Each guide covers prerequisites, installation and rollback.
- Splunk searches write hidden characters as escape codes, so copying cannot remove them.

**Windows app**

- Builds are reproducible: the same source gives an identical zip, which CI checks on every change.
- [Signing guide](docs/signing.md). The app is not signed yet.

**Support**

- [Production readiness and support](docs/support.md) lists what was tested, and where.
- The test suite now also runs on Python 3.15.

## 0.9.0 (30 December 2026)

**Know before you update**

- Reading a log is 7 to 13% slower than in 0.8.0, because Sarab checks more. Starting is faster and memory is lower.
- Some false alarms are left. On 20,000 made-up harmless Arabic, Persian and Urdu events there are 191 (about 1%), all
  "low" and all from the check "Names may appear swapped". They are copy commands with two right-to-left names side by
  side. An allow file can silence them, and `--fail-on medium` does not stop a pipeline for them.

**Finds more**

- Commands in base64: `powershell -enc`, `FromBase64String` and `base64 -d`. What is inside is checked like any text.
- False system folders: `C:\Windows \System32`, with a space after the name.
- Characters that an old program read as separate bytes (`â€®`). This found a real attack that 0.8.0 missed.
- Hidden characters at the edge of an account name, one lone tag character, a file ending after a zero byte or a line
  separator, addresses with other dots or raised digits, words in small capitals, and well-known web addresses with
  accents.
- An `.evtx` file that is shorter than it says is reported as cut off.

**Fewer false alarms**

- The check for swapped names stops at the end of the command. It took the two names of a person for two files.

**Faster and safer**

- Starting takes about half the time, and memory is 35 MB, before 49. The new checks make reading a log 7 to 13% slower
  than in 0.8.0; `sarab watch` is faster.
- One very long field name could keep Sarab busy for minutes. Such a line now takes half a second.
- What stands before the damage in a cut `.gz` file is always checked. Before, a small file could be lost as a whole.
- GitHub compares the speed and memory of each change with the last release.

**SIEM rules**

- The web address rule also finds a reversing character that was sent as it is, which Apache writes as `\xe2\x80\xae`.
- The QRadar searches give the same result whether `MATCHES` looks inside the text or wants all of it to fit. IBM's
  pages do not say which it is.
- GitHub checks the form of every query, runs every pack in its own regex engine, and runs both Elastic packs in the
  real Elasticsearch.
- The labs show that Elastic drops a web address with one raw letter in it, and that Wazuh cannot read a line with one in
  the browser name. [docs/siem.md](docs/siem.md) says what each SIEM loses.

**Settings for a whole company**

- `extends` lets a team start from shared settings and change only what it needs. `sarab config FILE` checks the files
  and shows where each setting comes from.
- `allow` in a settings file can be a list, and is looked for beside that file first.

**Checking code**

- Instructions for AI assistants are also found in comments of any file (low), in link titles, and in parts of a page
  that nobody sees: white text, text outside the page, templates.
- Hidden messages written as HTML number codes are found.
- More deceptive file names: two endings, many spaces before the real ending, control characters, a dot or space at the
  end. With `--diff`, the names of new, renamed, empty and binary files are checked too.

**Watching a live log**

- "Watching" is said once the log is open. A line written just after the message could be skipped before.
- `--state FILE` remembers the place. After a restart no line is lost and no finding is repeated, also when the log was
  renamed, copied or packed in between. Findings your SIEM has not taken yet are sent then.
- When a log is replaced, the last lines of the old file are read first if that file is still there.
- `--syslog tcp://HOST:PORT`, inside your own network. If the server closes the connection, Sarab connects again before it
  sends.
- A service manager can stop it (SIGTERM) without losing its place.

**Releases and the container**

- The Windows app is built from locked packages with fixed hashes, and each release has a list of what is inside it (SBOM,
  CycloneDX) and a `SHA256SUMS` file.
- The container is 10% smaller, has no tools for installing packages, and works read-only, without network and without any
  rights. GitHub tests it that way.

**The page**

- On a phone, the HTML report shows the evidence in full width. It was squeezed to nothing. The page's top bar fits too.
- GitHub opens the page in a real browser: text from a log stays text, everything works with the keyboard alone, nothing
  is wider than a phone, colours have enough contrast, and the report fits its paper, in English and Arabic.

**VirusTotal**

- `--virustotal` says how many hashes it will send before it sends them. It tries again when VirusTotal is busy, and says
  clearly when the computer is offline.
- The app asks about the same file once an hour, and asks nothing while your limit is reached.

**Documents**

- [The threat model](docs/threat-model.md), and in [the team guide](docs/teams.md) a service for Linux and what to know
  before you update.

**Output**

- `--hide-allowed` leaves allowed findings out of SARIF, so that they do not come back as open on GitHub. The GitHub Action
  uses it. A finding about a file name points to line 1.
- JSON, CSV and SARIF carry `schema_version`. [docs/output.md](docs/output.md) says what may change and what may not.

## 0.8.0 (30 December 2026)

**Finds more**

- **More kinds of coded text**: long and short `\u` codes, HTML names such as `&zwnj;`, characters that PowerShell
  builds from numbers, coded mail subjects, and escape signs around an odd letter.
- **Shows the way**: a coded finding lists every step from the stored text to what it means (`layers` in JSON).
- **How sure is it?** Every finding has a score from 0 to 100 with the reasons, such as "another trick in the same
  record" or "a document program started it". A medium finding becomes high only with a second trick beside it.
- Port numbers and addresses in the digits of any script, also mixed with normal digits.
- Codes in octal, `<U+200B>`, `\x{200b}` and `\N{U+200B}`, messages hidden in variation selectors or zero-width
  characters, more terminal codes, more kinds of blank space, and more fake web addresses.

**Fewer false alarms**

- An Arabic, Persian or Hebrew program name with a right-to-left mark before `.exe` is quiet when the mark changes
  nothing you see. If it moves anything, or the name has a second ending such as `.pdf`, it is still reported. The
  SIEM rules cannot draw the name, so they still report both.
- `cp -p` before an Arabic file name is no longer read as a port.
- A new exam with other tricks, and 2,016 harmless Arabic, Persian and Urdu events. The first scores, before anything
  was fixed, are in [docs/benchmarks.md](docs/benchmarks.md).

**SIEM rules**

- The `elastic-lucene` pack was run in a real Elasticsearch for the first time. It works, like the EQL pack.
- The QRadar pack has all 14 rules (before: 13).
- The Defender, Sentinel, Cortex and QRadar queries show hidden characters as codes such as `\x{202E}`, so nothing gets
  lost when you copy them. Splunk searches read only events that have the field, not every event.
- Every pattern now runs in the same kind of regex engine as its product: RE2, Java or PCRE. GitHub builds every pack
  again on each change, so a pack cannot fall behind the rules.
- [docs/siem.md](docs/siem.md) says what each pack was tested on, and what the rules miss that the scanner finds.

**Source code (`sarab code`)**

- `--since origin/main` and `--diff` look only at what a change adds. The GitHub Action has the input `base` for it. A
  change cannot hide a file with `.gitattributes`, or move the line numbers with a stray return character.
- Reads out hidden messages: tag characters, variation selectors and zero-width characters, also as `\u` codes in JSON,
  YAML and TOML. New: instructions in the hidden parts of a page, and file names that are not what they look like.
- Finds many more invisible characters and lookalike letters, and styled letters that Python runs as normal ones.
- No longer complains about Persian and Hindi words, emoji, the flag of Scotland, `2πr` or `JSONом`.
- The Action reads all lines of `paths` (before: only the first), installs fixed versions with hashes in its own folder,
  and leaves the project's own Python alone. Every action and the Docker image are pinned to an exact version.

**For teams**

- **Changed:** `sarab watch` needs `--allow-private` to send to an address inside your own network, and nothing goes over
  the internet without TLS any more. New: `--syslog tls://HOST:PORT`. Cloud metadata addresses and redirects are refused,
  the webhook address never appears in an error, and a server that is down gets more tries, further and further apart.
- **Changed:** an allow entry that would silence a whole check or every file of a kind needs `broad = true`. New: `owner`
  and `expires`, with a warning two weeks before.
- `sarab watch` notices a log that was emptied and has already grown past the old place.
- SARIF: a fingerprint for each finding that stays the same when lines move, advice as Markdown, "under review" for
  baseline entries nobody has checked, and a note when a file was not read to its end.
- The page and the HTML report show every character with its code, as stored and as drawn, and the page shows how sure
  Sarab is and each step of the decoding. Only their own script and style can run (CSP hashes), and the keyboard keeps
  its place after a click.

**Harder to hide from**

- `sarab watch` skipped a line that starts like a PDF, a zip or a program. Anyone who can write into a log could use
  that. Now every line is checked, and a log file that only starts that way is read too.
- One open quote in a CSV file could hide the next 10 MB.
- Very long lines, records with many repeated names, files that grow enormously from a small `.gz`, and big standard
  input no longer fill the memory or take minutes. When Sarab stops early, it says so and exits with code 2.

**Fixed**

- A crafted event with one very long line of spaces could keep the hash finder busy: 13 seconds for 40,000 spaces, and
  4 times as long for twice as many.
- An answer from VirusTotal that was cut off or nested too deeply stopped the scan. It now gives a message.
- The web page's answer to a refused request could get lost on Windows.
- The labs' `password` command says which file the password is in, instead of printing it.

## 0.7.0 (30 December 2026)

- **File hashes in findings.** When the log has the hash of a file, every output shows it with a link to the file's
  VirusTotal page. Sarab says which file the hash belongs to: when `cmd.exe` starts a disguised program, the log
  often has only the hash of `cmd.exe`.
- **Ask VirusTotal**, with your own key: a button in the app, and `sarab scan --virustotal`. Only the hash is sent,
  and only when you ask. The browser-only page has the link, but not the button.
- **New look for the app and the web page**: a short list first, and the full story when you open a finding. It has a
  search box and a severity bar. The same trick in two fields of one record is now one card there, so
  the number can be lower than in the command line.
- **Export report as PDF**, with options: the title, who prepared it, a full or short report, which severities, and
  the VirusTotal results. It starts with a summary table, and prints on A4.
- A finding with no hash now says so, and why, instead of only leaving out the VirusTotal button.
- **More detail in each finding**: when it happened, the computer, the user, and what started the program, if the log
  has them (also `event` in JSON). VirusTotal answers also show the file type, size, first seen date, known names,
  test runs, and what each antivirus engine calls the file.
- CEF lines have `fileHash` for the disguised file, and CSV has three new columns at the end.

## 0.6.0 (30 December 2026)

- **Windows app**: `sarab.exe` opens Sarab in its own window. No Python and no installation. `sarab-cli.exe` in the
  same zip has every command.
- **A page to try Sarab in the browser**, with nothing to download. Python runs inside the page, and the page's
  own security policy stops it from sending the log anywhere. It cannot read `.evtx` files.
- **Paste a few log lines** into the web page instead of choosing a file.
- **Packages for Microsoft Sentinel, Palo Alto Cortex and Fortinet FortiSIEM**, in `integrations/`. They have not
  been run in those products yet.
- New rule pack: `sarab rules --to cortex`. Quotes inside its patterns are written as `\x22`, because the public
  converter left them in a form that broke the query.
- **Bigger files in the web page**: 10 GB instead of 100 MB (1 GB for `.evtx`, 2 GB in the browser-only page). Files
  are now checked piece by piece instead of being loaded into memory first.
- `sarab web --window` opens the page as an app window.

## 0.5.0 (29 December 2026)

**Finds tricks nobody listed**

- Before, Sarab knew the special characters its author had thought of. Trying every Unicode character showed how
  little that was: 41 of 2,218 invisible characters and marks. Now it works out what a word looks like, using
  Unicode's list of lookalikes and the characters Windows turns into normal ones (`sarab/lookalikes.json`).
- New check `imitates-program`: a word that looks like one of about 100 known programs but is stored differently.
  Any of Unicode's 149,123 characters inside such a name is found. It also finds names made with ordinary keys:
  `svch0st.exe`, `srnss.exe`, `scvhost.exe`.
- New checks `disguised-sign` (dots, slashes, colons and dashes that only look normal) and `odd-space`.
- Lookalike letters from every alphabet, not only Greek and Cyrillic, and marks from every script, not only Arabic.
- Sarab spells these characters out in its findings, for example `evil[U+2024]com`.
- `tools/harmless_words.py` counts false alarms on 77,503 real words and dates in every language Windows knows: 1.

## 0.4.0 (29 December 2026)

**Catches more**

- Two new rules (14 in all), for lookalike letters and for swapped Arabic names in a copy that deletes. With them
  Sarab's rules catch 15 of 15 tricks in Elastic, and in Wazuh with the lab's new Apache decoder. It was 13 and 12.
- Tested on 4,535 variants of the tricks (`tools/variants.py`) instead of one example each. The first run missed
  280 with the rules and 2,380 of 18,140 log forms with the scanner. Fixed: hidden characters before a file
  ending or in front of a name, marks next to digits, port numbers in quotes, swapped names in quotes.
- The scanner reads more coded text: Apache and nginx `\xe2\x80\x8c`, `&#x202E;`, text coded twice (`%25E2`), and
  Linux audit commands split into `a0= a1= a2=`.

**Fewer false alarms, and faster**

- Tested on about 2 million records from two public collections of real logs. The first run raised 147 false alarms, because
  Windows writes invisible direction marks in its own dates, and because of odd line ends in scripts. Fixed.
- Scanning is about 4 times faster on Windows event logs saved as JSON (2 to 8 MB a second for one process on a
  laptop): text with only English letters skips the checks that need a special character.

**Harder to stop or fool**

- One zero byte in a web log no longer makes Sarab call the whole log binary.
- Repeated JSON names, extra CSV columns and very deep JSON are checked instead of being dropped.
- A damaged `.evtx`, `.gz`, JSON or CSV file keeps everything found in its good part, and says what was damaged.
  One failing file no longer stops the others.
- `sarab watch` keeps going when the network fails, and reads the last lines written before a log is rotated.
  Slack commands such as `<!channel>` in log text are made harmless.
- `--baseline` entries for list fields such as `args[0]` now match, and strange field names no longer break the file.
- Folder scans find `syslog`, `access_log`, `app.log-20261229` and similar names. `sarab code` reads UTF-16 files,
  says how many files it skipped, and its line numbers match an editor's.
- File names are cleaned before they are printed, so a name cannot control the terminal.

**New**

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
