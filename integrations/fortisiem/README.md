# Sarab for Fortinet FortiSIEM

## The rules

FortiSIEM reads Sigma rules itself. Go to **Resources > Rules > Import > Import SIGMA Rule**, choose **URL**, and
paste one of these addresses. FortiSIEM then shows the rule, so you can check its filter before saving.

| Rule | Level | Address |
|---|---|---|
| Arabic Digit Inside A Latin Word | medium | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/arabic_digit_inside_latin_word.yml` |
| Port Number Written In Arabic Digits | medium | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/arabic_digits_as_port.yml` |
| Arabic Mark Inside A Latin Word | high | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/arabic_mark_inside_latin_word.yml` |
| Blank Characters Before Program File Ending | high | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/blank_padding_before_file_ending.yml` |
| Text Direction Character In Program Name | high | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/direction_control_in_program_name.yml` |
| Hidden Character Inside A Latin Word | high | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/hidden_character_inside_latin_word.yml` |
| Long Dash In PowerShell Command | medium | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/long_dash_in_powershell.yml` |
| Lookalike Letter Inside A Latin Word | medium | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/lookalike_letter_inside_latin_word.yml` |
| Swapped Names In A Copy That Deletes | low | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/swapped_names_in_destructive_copy.yml` |
| Wide Characters In Web Address | medium | `https://raw.githubusercontent.com/MRJABERS/sarab/main/sarab/rules/wide_characters_in_web_address.yml` |

These are the 10 Windows rules. Fortinet says its import works for Windows rules, and only partly for others.

## The scanner's findings

1. Under **Admin > Device Support > Parsers**, add a parser with the text of [sarab-parser.xml](sarab-parser.xml).
   Validate and test it there, then enable it.
2. Under **Resources > Rules > Import**, import [sarab-rule.xml](sarab-rule.xml). It makes an incident for each
   medium or high finding.
3. Send the findings:

```
sarab watch app.jsonl --syslog YOUR-COLLECTOR:514 --allow-private
```

This line tests the parser:

```
<10>1 2026-12-29T10:00:00.000Z web01 sarab - - - CEF:0|MRJABERS|Sarab|1.0.0|imitates-program|Word disguised as a known program|8|msg=svch0st.exe fname=app.jsonl cs1Label=field cs1=CommandLine cs2Label=where cs2=line 4 cs3Label=technique cs3=T1036.005 cs4Label=todo cs4=Check the file
```

**Check it** with the [test events](../../docs/siem-validation.md#fortisiem).

**Undo:** Resources > Rules: clear **Active** for the rules you imported, or delete them. Admin > Device Support >
Parsers: clear **Enabled** for `SarabParser` or delete it, then press **Apply**.

FortiGate and FortiAnalyzer are not covered: they do not take rules for other machines' logs in this way.
Not yet confirmed in a live FortiSIEM: see [what has been tested](../README.md#what-has-been-tested).
