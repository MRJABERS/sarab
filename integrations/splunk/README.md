# Sarab for Splunk

[sarab_rules](sarab_rules) is a Splunk app with 14 saved searches, one for each rule, all disabled by default.
Tested in Splunk Enterprise 10.9.0 with the 14 test events: each search found its own event and raised an alert. Production
log sources and Splunk Cloud are unconfirmed.

**You need:**

| Rules | Field | From |
|---|---|---|
| 12 rules on commands and programs | `CommandLine`, `Image` | the Splunk Add-on for Sysmon. Windows event 4688 has other names: see below |
| 2 rules on web logs | `http_user_agent`, `url` | an add-on that follows CIM, such as the one for Apache |

**Install:**

1. Copy the folder `sarab_rules` to `$SPLUNK_HOME/etc/apps/` on the search head, and restart Splunk. In Splunk Cloud,
   make a `.tar.gz` of the folder and upload it as a private app.
2. Set your own index under Settings > Advanced search > Search macros: `sarab_process_index` and `sarab_web_index`.
   The default, `index=*`, works but searches every index.
3. Check it with the [test events](../../docs/siem-validation.md#splunk).
4. Settings > Searches, reports, and alerts > **Enable** each search. They run every 10 minutes, and fill
   Activity > Triggered Alerts. Add an email or another action if you want one.

**Undo:** disable the searches, or delete the folder `sarab_rules` and restart. Nothing else is changed.

**Windows event 4688:** its fields are `Process_Command_Line` and `New_Process_Name`. Make field aliases to `CommandLine`
and `Image` for that source type, and undo it by deleting the aliases.

**Apache** writes a hidden character as `\xe2\x80\x8c`, and Splunk keeps the line as it is. Both web rules look for that
form too.
