# SIEM rules: what is tested, and what they miss

Sarab gives your SIEM two things. The **rules** (`sarab rules --to splunk`) run inside the SIEM. The **scanner**
(`sarab watch`) runs beside it and sends its findings. The scanner sees much more, and this page shows how much.

## How each pack is tested

| Pack | Rules | Tested in | Not tested |
|---|---|---|---|
| `elastic-eql`, `elastic-lucene` | 14 of 14 | the real Elasticsearch 9.6.0 | inside Kibana's own pages, and as alert rules |
| Wazuh (`lab/wazuh`) | 14 of 14 | the real Wazuh 5.0.0, on 29 December 2026 | other log sources than Sysmon, auditd and Apache |
| `defender` | 12 of 14 | the patterns in RE2, Microsoft's kind of regex engine | the real product |
| `sentinel-web` | the 2 web rules | the patterns in RE2 | the real product |
| `cortex` | 12 of 14 | the patterns in RE2 | the real product |
| `qradar` | 14 of 14 | the patterns in Java's regex engine | the real product |
| `splunk` | 14 of 14 | the patterns in PCRE | the real product |

Each pack must find the 15 tricks and all their variants (4,550 events; 3,864 for `defender` and `cortex`, and 686 for
`sentinel-web`, which have fewer rules). It must also stay quiet on 3,828 harmless events. All of them do, apart from
the two known cases below. Repeat it with `python tools/check_packs.py`, and with `lab/elastic/packs.py` for Elastic.

GitHub also builds every pack again on every change, and stops if one no longer matches Sarab's rules.

**Before you use a pack, check the field names on your own logs.** They differ between setups, and no test here can see
that. In QRadar, add `LAST 24 HOURS` or another time: without one, a search reads only the last 5 minutes.

## Two known false alarms

A single pattern cannot avoid these. The scanner does.

- **An Arabic program name with a mark before `.exe`.** The scanner draws the name to see that the mark changes nothing.
  A SIEM cannot draw it.
- **`mkdir -p ٢٠٢٦`**: the digits after `-p` look like a port.

## What the rules miss

The exam of `tools/holdout.py`: 440 tricks that are not in Sarab's own list. The scanner was improved after its first
score of 332, and the rules were not changed.

| Kind of trick | Rules | Scanner |
|---|---|---|
| Direction characters | 40 of 40 | 40 of 40 |
| Right-to-left marks in a file name | 40 of 40 | 40 of 40 |
| Invisible characters in a word | 16 of 40 | 40 of 40 |
| Lookalike letters | 10 of 40 | 38 of 40 |
| A character written as a code (`%E2%80%AE`, `\u202e`, `&rlm;`) | 4 of 40 | 40 of 40 |
| Coded mail headers | 4 of 40 | 40 of 40 |
| Ports and addresses in other digits | 2 of 40 | 40 of 40 |
| Odd spaces | 4 of 40 | 39 of 40 |
| Terminal codes | 3 of 40 | 40 of 40 |
| Hidden messages | 12 of 40 | 40 of 40 |
| Fake web addresses | 11 of 40 | 37 of 40 |
| **All** | **146 of 440** | **434 of 440** |

Repeat it with `python tools/holdout.py --rules` and `python tools/holdout.py`.

Why the difference:

- **A rule reads the text as it is stored.** The scanner first undoes codes, up to 3 layers deep.
- **A rule needs a list.** The scanner works out what a word looks like, from Unicode's own tables.
- **Apache writes hidden characters as `\xe2\x80\x8c`.** Sarab's user agent rule looks for both forms. The others look only
  for the character itself, so on Apache logs use the scanner. Wazuh's own Apache reader cannot read such a line at all;
  the [Wazuh lab](../lab/wazuh) has a small decoder for it.

So use the rules for a quick start, and the scanner where it matters.
