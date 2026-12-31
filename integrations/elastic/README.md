# Sarab for Elastic Security

[sarab-rules.ndjson](sarab-rules.ndjson) has all 14 rules as detection rules for Kibana, with ATT&CK and severity.
Verified in Kibana 9.6.0: all 14 rules were imported, each raised its alert, and the harmless events raised none.

**You need** events with ECS fields, as Elastic Defend, Elastic Agent and Winlogbeat write them:

| Rules | Field |
|---|---|
| 12 rules on commands and programs | `process.command_line`, `process.executable` |
| 2 rules on web logs | `user_agent.original`, `url.original` |

They look in `logs-*`, `winlogbeat-*`, `auditbeat-*` and `filebeat-*`. Other names: change the index patterns of the rule.

**Import:**

1. Security > Rules > Detection rules > **Import rules**, and choose the file.
2. The rules are off. Filter by the tag `Sarab`, and check them with the
   [test events](../../docs/siem-validation.md#elastic).
3. Select them > Bulk actions > **Enable**. They run every 5 minutes; the first run can take that long.

**Update:** import the new file, and tick "Overwrite existing detection rules". Your own changes to the rules are lost.

**Undo:** filter by the tag `Sarab`, select all > Bulk actions > **Disable** or **Delete**.

**Apache:** Elastic's Apache reader drops a web address that has a raw hidden byte, so no rule can see it. A hidden
character in the browser name is kept as `\xe2\x80\x8c`, and the rule finds that. [More](../../docs/siem.md).
