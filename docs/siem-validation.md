# Check Sarab's rules in your SIEM

This procedure takes about five minutes: create 20 harmless test events, paste one search, and read **PASS** or **FAIL** on
each line. Use a test computer and a test workspace first, and inform your team, because the events resemble an attack.

Everything is in [integrations/validation](../integrations/validation). It is made from the same rules that you import.

## 1. Without any logs

These two carry the test events inside the search. They show that the rules work in your product's own engine.

| Product | Paste this | Where |
|---|---|---|
| Defender, Sentinel | [microsoft-offline.kql](../integrations/validation/microsoft-offline.kql) | Advanced hunting, or Logs |
| Splunk | [splunk-offline.spl](../integrations/validation/splunk-offline.spl) | Search |

Pass: 20 lines, all `PASS`.

## 2. Make the test events

On a Windows test computer whose logs reach your SIEM, with command lines recorded (Sysmon, Defender, or event 4688):

```powershell
powershell -ExecutionPolicy Bypass -File integrations\validation\windows-events.ps1
```

On a Linux one. With the address of your own test web server, it also makes the 3 web events:

```
sh integrations/validation/linux-events.sh http://your-test-server
```

What they do: `cmd /c rem` and `true` do nothing with the text after them. Three copies of Windows' own `hostname.exe` get
deceptive names in a new temporary folder, run once, and are deleted. Your antivirus may still raise an alarm.

| Number | What it is | Expected |
|---|---|---|
| `SARAB-TEST-01` to `14` | one for each rule, in the order of the rules' file names | exactly that rule |
| `SARAB-TEST-91` to `96` | ordinary Arabic, Persian and French text, and an ordinary copy | nothing |

Without a test computer, use [events.jsonl](../integrations/validation/events.jsonl). It has
the same 20 events with Sysmon's field names, ready to load. `SarabExpect` is the rule that must find it.

## 3. Paste one search

Wait until the events are there: often 5 to 15 minutes.

### Microsoft Defender and Sentinel

| Where your events are | Paste |
|---|---|
| Defender XDR, or Sentinel with its connector | [defender-live.kql](../integrations/validation/defender-live.kql) |
| Sentinel, Windows event 4688 | [sentinel-security-live.kql](../integrations/validation/sentinel-security-live.kql) |
| Sentinel, web logs | [sentinel-web-live.kql](../integrations/validation/sentinel-web-live.kql) |

### Splunk

[splunk-live.spl](../integrations/validation/splunk-live.spl). Change `index=*` to your index.

If you load `events.jsonl` instead of making the events, 05 and 08 fail until Splunk knows the two web fields by their CIM
names. Add this to `props.conf` for the source type you use, here `_json`, restart Splunk, and remove it after the test:

```
[_json]
FIELDALIAS-sarab_url = "c-uri" AS url
FIELDALIAS-sarab_agent = "cs-user-agent" AS http_user_agent
```

### Elastic

[elastic-live.eql](../integrations/validation/elastic-live.eql), in Security > Timelines > Correlation, or as a new EQL
rule's preview. Pass: exactly 01 to 14.

### QRadar

[qradar-live.aql](../integrations/validation/qradar-live.aql): two searches. The first shows if the events arrived with the
right properties, the second what the rules find. Pass: exactly 01 to 14.

### Cortex

[cortex-live.xql](../integrations/validation/cortex-live.xql): two searches, the same way. Cortex has no web rules, so 05
and 08 are not in it.

### FortiSIEM

FortiSIEM makes its own searches from the Sigma rules, so there is nothing to paste. Import the 10 rules, make the
Windows events, and look under Incidents for each rule's name. Pass: 10 incidents, from 01, 02, 03, 04, 07, 09, 10, 11, 12
and 14.

### The scanner's findings, in any SIEM

```
sarab watch integrations/validation/events.jsonl --from-start --syslog YOUR-COLLECTOR:514 --allow-private
```

Stop it with Ctrl+C. Pass: a finding for each of 01 to 14 arrives as CEF, and none for 91 to 96.

## 4. Troubleshooting

| Result | Cause | Action |
|---|---|---|
| `NOT ARRIVED`, or a number is missing in search 1 | The log source is not connected, records no command lines, or has other field names | Search for `SARAB-TEST` alone. If the text is there, map its field to the name in the rule |
| `FAIL`, and `Got` says `none` | The event is there, but the text changed on the way: `?` or empty squares in place of the character | Look at the raw event. Set the log's way to UTF-8, or run the scanner on the machine itself |
| `FAIL` for 91 to 96 | A false alarm | Keep the rule disabled and [report it](https://github.com/MRJABERS/sarab/issues) |
| Only 05 or 08 fails | The web server or the SIEM changed the line. Apache writes `\xe2\x80\x8c`, which the rules know | See [what each product keeps](siem.md#what-the-rules-miss) |
| The product refuses the search | A field or property does not exist, or the search has an error | Check the needs in [integrations](../integrations), then report the exact message |

## 5. Record the result

| Check | Result |
|---|---|
| Product and version | |
| Offline search (Microsoft, Splunk) | |
| 01 to 14: which passed | |
| 91 to 96: quiet | |
| Scanner findings arrived | |
| Undo tried: rules off, then gone | |

When reporting results, share only this table and never your own logs.

## Test status

| Product | Result |
|---|---|
| Elastic 9.6.0 | PASS in the product: the search, and the imported rules with their alerts (`lab/elastic/validation.py --rules`) |
| Splunk Enterprise 10.9.0 | PASS in the product, 31 December 2026: 20 of 20 in the offline search, 20 of 20 in the live search with the two field aliases above, and an alert from each of the 14 searches in the app |
| Defender, Sentinel | Not run in the product. All 5 queries are accepted by Microsoft's own Kusto parser |
| QRadar, Cortex, FortiSIEM | Not run in the product |

For every product, CI confirms that the patterns match exactly the expected events.
