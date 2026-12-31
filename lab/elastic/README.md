# Elastic lab

A small Elasticsearch and Kibana on your own computer, to see Sarab's tricks hit Elastic's own
detection rules, and to try Sarab's rules after converting them the way a SOC would.

Everything stays on this computer: Elasticsearch and Kibana only listen on `127.0.0.1`, and the
lab's passwords are made fresh in `files/`, which is never uploaded. Elastic's rules are downloaded
into `files/` when you run the lab. They are under the Elastic License 2.0, so they are not part of Sarab.

## What you need

- Docker Desktop, running
- About 2 GB of free memory for Elasticsearch, 4 GB with Kibana, and 5 GB of disk
- Sarab installed (see the main README), plus the Sigma converter for Elastic:
  `pip install pysigma-backend-elasticsearch==2.3.0`

## Start

Run these from this folder (`lab/elastic`):

```
python lab.py setup            first time only: downloads Elasticsearch and Kibana 9.6.0 (about 5 GB;
                               --without-kibana downloads only the first)
python lab.py start            Elasticsearch only, about 1 minute
python lab.py start --kibana   with Kibana too, about 2 to 3 minutes
python lab.py password         where to find the password for the user elastic
```

Kibana is at http://127.0.0.1:5601. Log in as `elastic`.

Stop it with `python lab.py stop`. `python lab.py remove` deletes the lab's data.

## The exercise

**1. See what Elastic's own rules catch.**

```
python compare.py
```

Sarab's 15 attacks are loaded twice, written plainly and with the trick, along with Sarab's 50
normal events, in Elastic's field names (ECS). Then 786 of Elastic's EQL rules for Windows,
Linux and all systems are run on them. Look for lines marked `HIDDEN`: a rule caught the plain
attack but missed the tricked one. It takes about 2 minutes.

**2. See whether Elastic can read the web log lines that Wazuh could not.**

```
python web_reader.py
```

The same SQL injection request is sent through Elastic's own Apache pipeline with different
browser names and addresses. Then both ready-made packs look for 18 hidden and direction characters in the lines.

**3. Convert Sarab's rules and try them.**

```
python sarab_rules.py
```

Sarab's 14 Sigma rules are converted to EQL with pySigma, Elastic's Windows field names and a
few for Linux and web logs, then run on the same events, and on 4,535 variants of the tricks and 1,746
harmless events from `tools/variants.py`.

**4. Run the ready-made packs, as `sarab rules` prints them.**

```
python packs.py
```

The EQL pack runs as EQL searches, and the Lucene pack the way Kibana's search box sends it. It takes about
20 seconds. GitHub runs this on every change to Sarab.

**5. Look at the events in Kibana.** Start the lab with `--kibana`, open Discover and pick the
`Sarab events` data view to read the events one by one.

## Results on 29 December 2026

Elasticsearch 9.6.0, single node, on Windows 11 with Docker Desktop. Elastic's rules from
[elastic/detection-rules](https://github.com/elastic/detection-rules) at commit `ac02ecf`
(23 December 2026).

**Elastic's own rules.** 773 of the 786 rules ran (13 need fields such as IP addresses that
Sarab's events do not have). They caught 4 of the 15 plain attacks, and the trick hid 3 of those:

| Trick | Elastic rule that stopped firing |
|---|---|
| digit-lookalike | Unusual Parent-Child Relationship |
| lookalike-letter | Suspicious Windows Powershell Arguments |
| long-dash | the same rule |

The fourth, a `curl` download with wide letters in the web address, was caught either way: the
rule looks at `curl`, not at the address.

One trick did the opposite. Elastic has a rule for the reversed-name character itself,
*File with Right-to-Left Override Character (RTLO) Created/Executed*, so the tricked
`invoice[U+202E]fdp.exe` was caught and the plain one was not. Wazuh had no such rule.

They fired on 1 of the 50 normal events: `curl` saving an Arabic-named PDF, flagged as a
possible file transfer.

**Sarab's rules, converted.** Before this lab, 2 of the 12 rules Sarab had then could not be converted:

| Rule | What the converter refused | The fix in Sarab |
|---|---|---|
| terminal codes in a command | the `\x1b` escape: Elasticsearch's regex has no `\x` | the ESC character itself |
| wide letters in a web address | `(?i)` with a range of wide letters | `[hH][tT][tT][pP]` for the one word that needs it |

After the fix all of them converted. With the two rules added since, Sarab's 14 rules caught **15 of the 15**
tricked attacks, with 1 false alarm on the 51 normal events (the same Arabic program name ending in a
right-to-left mark that Sarab's scanner and the Wazuh lab report). They also caught **4,535 of 4,535** variants,
with no false alarms on the 1,746 harmless events.

On 30 December 2026 both ready-made packs of `sarab rules` were run as they are, with `python packs.py`: `elastic-eql` as
EQL searches, and `elastic-lucene` as a `query_string` search, which is what Kibana's search box sends when it is set to
Lucene. Both caught 15 of 15 tricks and 4,535 of 4,535 variants, with the same one false alarm. It was done twice: with
Elastic's own field types (`wildcard` for the command line and the web address), and with `keyword` for all.

**The web log.** Unlike Wazuh, Elastic's Apache pipeline (Apache integration 3.0.3) read every
line and kept the attack in `url.original`, whatever the browser name contained. But it stores
the browser name exactly as Apache wrote it: a hidden character arrives as the 12 letters
`\xe2\x80\x8c`, not as the character. A rule that looks only for the hidden character itself cannot
find it in Apache logs read this way, so Sarab's rule looks for the `\x` text too.

**The web address that disappears** (30 December 2026). A browser sends an unusual letter in an address as `%C3%A9`, but a
tool such as `curl` can send the bytes as they are, and Apache then writes `\xc3\xa9`. Elastic's pipeline reads such a line
without an error, but **leaves out the whole address**: `url.original`, `url.path` and `url.query` are not there. So an
SQL injection with `&x=é` added to it is not seen by any rule that looks at the address. The line itself is still in
`event.original`. The cause is the pipeline's `uri_parts` step, which refuses the address and is set to ignore that.
Until that changes, search `event.original` for `\\x`, or let Sarab's scanner read the log file itself: it finds them.

What the two web rules found in Apache lines that went through Elastic's pipeline, for 18 hidden and direction characters
(both packs, the same result):

| Where the character was | Found | Why |
|---|---|---|
| in the browser name | 18 of 18 | |
| in the address, as `%E2%80%AE` | 2 of 18 | on purpose: only U+202D and U+202E. Normal Persian and Arabic addresses have the others |
| in the address, as `\xe2\x80\xae` | 0 of 18 | the address is not there, see above |

## What Elastic's regex supports

Elastic's EQL `regex` uses Lucene's patterns. Found in this lab:

| Pattern | Python | Elasticsearch 9.6.0 |
|---|---|---|
| `\s` space | yes | yes |
| `\x1b` | yes | refused: write the real character |
| `(?i)` ignore case | yes | not in the pattern: pySigma writes `[pP]` for each letter, and refuses ranges it cannot fold |
| `^` and `$` | yes | not needed: a pattern must match the whole value, so pySigma adds `.*` |

## Limits

- The events are made up and loaded directly in ECS, the format Elastic Defend and Elastic Agent
  write. They were not collected by a real agent, which may store some fields differently.
- Only Elastic's EQL rules were run. Its KQL, ES|QL and machine-learning rules, and the rules
  for cloud and network integrations, were not.
- The [rules to import](../../integrations/elastic) ran as real alert rules in Kibana, but only on 20 test events
  (`python validation.py --rules`, needs `--kibana`).
- The Apache test used Elastic's pipeline on its own, not a full Elastic Agent.
