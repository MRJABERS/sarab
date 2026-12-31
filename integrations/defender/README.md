# Sarab for Microsoft Defender XDR

[all-rules.kql](all-rules.kql) has the 12 rules for process events in one query, so there is one thing to save.
Not run in a real Defender yet: the query was checked with Microsoft's own Kusto parser, and the patterns in RE2.

**You need** Microsoft Defender for Endpoint, which fills `DeviceProcessEvents`. Nothing to connect.
The 2 web rules are not here, because Defender has no table for web server logs. They are in the
[Sentinel package](../sentinel).

**Install:**

1. Hunting > Advanced hunting: paste [all-rules.kql](all-rules.kql) and run it. Look at what it finds now.
2. Check it with the [test events](../../docs/siem-validation.md#microsoft-defender-and-sentinel).
3. **Create detection rule**: name `Sarab`, every hour, severity Medium, category Defense evasion. Impacted entity: the
   device (`DeviceId`). Choose no automatic action. The column `SarabRule` says which rule it was.

For one detection for each rule, use `sarab rules --to defender --out rules/`.

**Undo:** Investigation & response > Detection > Custom detection rules > `Sarab` > **Turn off** or **Delete**.
