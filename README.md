# LogMirage

Can Arabic and right-to-left text hide an attack from a SOC analyst?

Arabic is written right to left, and commands are written left to right. When a log mixes them, the screen
can show things in a different order from what really ran. Hidden characters and Arabic digits can also stop
detection rules from matching. LogMirage measures both problems and suggests fixes.

It works only on made-up log events. It contains no malware and runs none of the commands it shows.

## Results

Tested on 27 December 2026 against 1,360 Windows process and file rules from
[SigmaHQ](https://github.com/SigmaHQ/sigma) (commit `7e5653f`).

| Trick | Example | Rules that catch it plain | With the trick | Suggested rule catches it |
|---|---|---|---|---|
| Reversed file name (well known) | `invoice[U+202E]fdp.exe` | 1 | 1 | yes |
| Arabic direction marks | `[U+2067]invoice.pdf[U+200F].exe` | 1 | **0** | yes |
| Swapped folders | two Arabic folder names in a copy command | 0 | 0 | no, fix the viewer |
| Hidden joiner in a tool name | `mimi[U+200C]katz.exe` | 1 | **0** | yes |
| Arabic digit as a letter | `svch[U+0665]st.exe` | 6 | **0** | yes |
| Port in Arabic digits | `--port` with 4444 in Arabic digits | 0 | 0 | yes |

False alarms on 30 made-up normal events from an Arabic-speaking office: 0 from the public rules, 1 from the
suggested rules (an Arabic installer whose name contains a direction mark).

## Run it

You need Python 3.10 or newer and Git.

```
pip install -r requirements.txt
git clone --depth 1 https://github.com/SigmaHQ/sigma
python -m logmirage --sigma sigma
```

Then open `report.html`. It shows what you see next to what is really there. Your antivirus may block a few of
Sigma's sample files, because they contain text from real attacks. That is expected.

| Option | What it does |
|---|---|
| `--export events.jsonl` | writes the made-up events, to load into your own SIEM lab |
| `--check-engine` | checks LogMirage's rule matcher on Sigma's own sample events |

## Suggested rules

The four rules in `rules/` are normal Sigma files. They are experimental: test them on your own logs first.

Swapped folders can't be fixed with a rule, because normal commands look the same. The log viewer has to draw
each part separately. The report does this with the HTML `<bdi>` tag.

## Limits

- The events are made up, and the same person wrote the tricks, the normal events and the rules. Real false
  alarm rates will be different.
- LogMirage has its own rule matcher. It is not a real SIEM, and your SIEM may clean or draw text differently.
- Only Windows process and file events are covered.
- The hidden joiner only beats checks on the name. With Mimikatz's usual commands typed after it, the public
  rule still matches.
- The reversed file name trick is not new. It is [ATT&CK T1036.002](https://attack.mitre.org/techniques/T1036/002/).

## Tests

```
python -m unittest discover tests
```

## Use it responsibly

Use this to test and improve detections on systems you own or have permission to test.

## License

[MIT](LICENSE). Sigma rules are not included here. They have their own
[license](https://github.com/SigmaHQ/Detection-Rule-License).
