# Wazuh lab

A small Wazuh 5 SIEM on your own computer, to see Sarab's tricks hit a real SIEM.
Wazuh 5 uses Sigma rules, the same kind as Sarab's.

Everything stays on this computer: Wazuh only listens on `127.0.0.1`, and the lab's
passwords and certificates are made fresh in `files/`, which is never uploaded.

## What you need

- Docker Desktop, running
- About 6 GB of free memory while the lab runs, and 3 GB of disk
- Sarab installed (see the main README)

## Start

Run these from this folder (`lab/wazuh`):

```
python lab.py setup      first time only: downloads Wazuh 5.0.0 (about 1.4 GB)
python lab.py start      takes 2 to 5 minutes
python lab.py password   where to find the dashboard password
```

Then open https://127.0.0.1:8443 and log in as `admin`. Your browser will warn about
the certificate: the lab made its own, so this is expected here.

Stop it with `python lab.py stop`. `python lab.py remove` deletes the lab's data.

## The exercise

**1. See what Wazuh catches on its own.**

```
python compare.py
```

Each of Sarab's 15 attacks is sent twice: written plainly, then with the trick. Look for
lines marked `HIDDEN`: Wazuh caught the plain attack but missed the tricked one.

**2. See a trick that stops Wazuh reading the log at all.**

```
python web_reader.py
```

The same SQL injection request is sent with different browser names and addresses. With a hidden
character, an accented letter or an Arabic word in the name, Wazuh cannot read the line,
so none of its web rules check it.

**3. Add Sarab's rules and try again.**

```
python load_rules.py
```

This loads Sarab's 14 rules and a small Apache decoder into Wazuh's test space, sends the tricked attacks
again, and then 300 other variants of them. It takes about 1 minute.

**4. Look at them in the dashboard.** Open Ruleset management, switch the space selector to
Test, and find the `sarab` integration.

## Results on 28 December 2026

Wazuh 5.0.0, single node, on Windows 11 with Docker Desktop.

**Wazuh's own rules (636 of them, before Sarab's are added).** They caught 4 of the 15 plain
attacks. The trick hid all 4:

| Trick | Wazuh rule that stopped firing |
|---|---|
| reversed-name | Program with a document extension before .exe started |
| arabic-direction | the same rule |
| digit-lookalike | Windows system process name started outside System32 |
| hidden-agent | Suspicious user-agents related to recon tools |

The other 11 attacks were not caught even when written plainly, so their tricks had nothing to hide.

**With Sarab's 14 rules and its Apache decoder** (29 December 2026), Wazuh caught **15 of the 15**
tricked attacks, and 300 of 300 other variants of them. Without the decoder it is 14 of 15: Wazuh cannot
read the line with the hidden browser name at all (see below).

Repeated on 30 December 2026 after the web address rule was changed: 15 of 15 and 300 of 300 in three runs. A run right
after the new rules were loaded missed one trick (hidden-joiner), and the next one found it. So if a trick is missed
directly after loading, run the script again.

**False alarms on Sarab's normal events.** Wazuh's own rules fired on 2 (7-Zip and tar
making archives: low-level notices, not attack alerts). Sarab's rules fired on 1: an Arabic
program name ending in an invisible right-to-left mark before `.exe`. Some Arabic keyboards
type that mark, so this alarm can happen on honest files. Sarab's own scanner has the same one.

**The web log problem.** In Apache's log, Wazuh caught a SQL injection in a normal line.
When the browser name in the same line had a hidden character, an accented letter, an
Arabic word or a tab, Wazuh could not read the line and caught nothing. That is not only
an attack trick: an Arabic app name in a real visitor's browser name would do it too.

The web address does not have this problem (30 December 2026): with `\xc3\xa9` or `\xe2\x80\xae` in the address, Wazuh
read the line and caught the SQL injection. Elastic is the other way round, see the [Elastic lab](../elastic).

A rule cannot fix this. Wazuh's rules cannot look at the original line (`event.original` never matched), and
Wazuh's default settings do not keep unread lines (`index_unclassified_events` is off). The cause is that
Wazuh's Apache decoder treats `\` as an escape sign and does not know `\x`. The two decoders in
[`decoders.py`](decoders.py) read the same line without that. They are made for this lab: they read Apache's
common line format only, and set fewer fields than Wazuh's own decoder.

## What Wazuh's rule patterns support

Found by testing in this lab. Sarab's normal rules use Python patterns, so the lab has its own
copies in `wazuh_patterns.py`.

| Pattern | Python | Wazuh 5.0.0 |
|---|---|---|
| `(?i)` ignore case | yes | no: write `[pP]` |
| `\s` space | yes | no: write `[ \t]` |
| `\.` `\[` `\x1b` | yes | no: write `[.]`, or the real character |
| `[[]` | yes | refused when the rule is loaded |
| `/` anywhere | yes | the rule never matches |
| `[ -@]` a range from a space | yes | refused: Wazuh writes a space as `_ws_` first |
| `$`, `{2,5}`, ranges | yes | yes |

Because of the `/` limit, two Wazuh rules are a little wider than Sarab's own: the web
address rule looks at the whole address, not just the server name, and the Linux script
rule looks at the whole path, not just the file name.

## Limits

- The events are made up and written in the exact format of Sysmon, auditd and Apache. They
  were not collected from real machines.
- The results come from Wazuh's rule tester, which its documentation says matches rules
  the same way its detectors do. They were not sent through a Wazuh agent.
- Apache writes unusual characters as `\xhh`. That is the format tested here; other web
  servers may behave differently.
