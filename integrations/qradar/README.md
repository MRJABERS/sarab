# Sarab for IBM QRadar

`sarab rules --to qradar` prints 14 AQL searches. Not run in a real QRadar yet: the patterns were run in Java's regex
engine, the kind that QRadar uses.

**You need these properties.** Without one of them, AQL refuses the search:

| Rules | Property | From |
|---|---|---|
| 12 rules on commands and programs | `Command`, `Process Path`, `Process Name` | IBM's content extensions for Windows (Sysmon) and Linux |
| 2 rules on web logs | `URL`, `User Agent` | IBM's extensions for web logs |

The searches read log source types 12 (Windows) and 11 (Linux). Check these numbers in your QRadar first:

```sql
SELECT DISTINCT devicetype, LOGSOURCETYPENAME(devicetype) FROM events LAST 24 HOURS
```

**Install:**

1. Check it with the [test events](../../docs/siem-validation.md#qradar). It takes one paste.
2. Log Activity > Advanced Search: paste a search from `sarab rules --to qradar`, with `LAST 24 HOURS` at the end.
   Without a time, AQL reads only the last 5 minutes.
3. Save Criteria, with a name that starts with `Sarab`.
4. For alarms, make a rule in the Rule Wizard with the test for an **AQL filter query**. Paste only what follows `WHERE`.

**Undo:** disable or delete the rules and saved searches whose name starts with `Sarab`.
