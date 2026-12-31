# Sarab in your SIEM

There are two ways, and they work together:

1. **Rules**: import Sarab's rules, and your SIEM looks for the tricks itself. Nothing else to install.
2. **Scanner**: run `sarab watch` next to a log, and it sends each finding to your SIEM. This catches more,
   because the scanner works out what a word *looks like*. A SIEM rule can only match a pattern.

| SIEM | Rules | Scanner findings |
|---|---|---|
| [Microsoft Sentinel](sentinel) | one-click Azure template | CEF connector, with an alert rule |
| [Palo Alto Cortex XSIAM and XDR](cortex) | correlation rules (JSON) | Broker VM syslog, with alert rules |
| [Fortinet FortiSIEM](fortisiem) | its own Sigma import | syslog, with a parser and a rule |
| [Elastic Security](elastic) | detection rules to import | CEF or JSON |
| [Splunk](splunk) | a small app | CEF over syslog |
| [Microsoft Defender XDR](defender) | one query for a custom detection | - |
| [IBM QRadar](qradar) | AQL searches | CEF over syslog |
| [Wazuh](../lab/wazuh) | rules and a decoder in the lab | CEF or JSON |

Each page says what you need, how to install it, and how to undo it. Then
[check it with test events](../docs/siem-validation.md): one paste, and each line says PASS or FAIL.

```
sarab watch /var/log/nginx/access.log --syslog YOUR-COLLECTOR:514 --allow-private
```

This sends CEF over UDP, which is not encrypted, so use it inside your own network.

## What has been tested

The Wazuh and Elastic labs run the real products, and the Splunk app was tested in Splunk Enterprise 10.9.0. **The Sentinel,
Defender, Cortex, FortiSIEM and QRadar files have not been run in those products yet**, because that needs a licence or an
account. What was checked instead:

- Sentinel and Defender: every query with Microsoft's own Kusto parser, and every pattern in RE2, their kind of regex
  engine.
- QRadar: every pattern in Java's regex engine.
- Cortex: every field against Palo Alto's API reference, and every pattern in RE2.
- FortiSIEM: the parser's pattern against real `sarab watch` output, using Fortinet's published format.

Try them in a test workspace first. If something does not import,
[open an issue](https://github.com/MRJABERS/sarab/issues) with the exact message.
