# Sarab for Microsoft Defender XDR

[all-rules.kql](all-rules.kql) has the 12 rules for process events in a single query.
The query is validated with Microsoft's Kusto parser and the patterns in RE2. It has not been run in Defender itself.

**You need** Microsoft Defender for Endpoint, which fills `DeviceProcessEvents`. Nothing to connect.
The 2 web rules are not here, because Defender has no table for web server logs. They are in the
[Sentinel package](../sentinel).

**Install:**

1. Hunting > Advanced hunting: paste [all-rules.kql](all-rules.kql), run it, and review the results.
2. Check it with the [test events](../../docs/siem-validation.md#microsoft-defender-and-sentinel).
3. **Create detection rule**: name `Sarab`, every hour, severity Medium, category Defense evasion. Impacted entity: the
   device (`DeviceId`). Choose no automatic action. The column `SarabRule` says which rule it was.

For one detection for each rule, use `sarab rules --to defender --out rules/`.

**Undo:** Investigation & response > Detection > Custom detection rules > `Sarab` > **Turn off** or **Delete**.
