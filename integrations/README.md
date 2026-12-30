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
| [Wazuh](../lab/wazuh), [Elastic](../lab/elastic) | tested in the real products | CEF or JSON |
| Splunk, QRadar, Defender | `sarab rules --to splunk` | CEF over syslog |

```
sarab watch /var/log/nginx/access.log --syslog YOUR-COLLECTOR:514 --allow-private
```

This sends CEF over UDP, which is not encrypted, so use it inside your own network.

## What has been tested

The Wazuh and Elastic labs run the real products. **The Sentinel, Cortex and FortiSIEM packages have not been
run in those products yet**, because that needs a licence. What was checked instead:

- Sentinel: every query with Microsoft's own Kusto parser, and every pattern in RE2, the regex engine Sentinel uses.
- Cortex: every field against Palo Alto's API reference, and every pattern in RE2.
- FortiSIEM: the parser's pattern against real `sarab watch` output, using Fortinet's published format.

Try them in a test workspace first. If something does not import,
[tell me](https://github.com/MRJABERS/sarab/issues) what the product said.
