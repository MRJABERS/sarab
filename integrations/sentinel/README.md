# Sarab for Microsoft Sentinel

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FMRJABERS%2Fsarab%2Fmain%2Fintegrations%2Fsentinel%2Fazuredeploy.json)

The button opens Azure with [azuredeploy.json](azuredeploy.json) filled in. Choose the resource group of your
Sentinel workspace, then:

| Setting | Choose |
|---|---|
| `workspace` | the name of the Log Analytics workspace that has Sentinel |
| `processEvents` | `defender` if you have the Defender XDR connector (12 rules), `security` for Windows event 4688 with command lines switched on (10 rules), or `none` |
| `includeWebRules` | `true` if web logs reach Sentinel's `_Im_WebSession` parser (2 rules) |
| `includeScannerFindings` | `true` if you send `sarab watch` findings to the CEF connector (1 rule) |

Choose only what you have: Sentinel refuses a rule whose table does not exist. You need the Microsoft Sentinel
Contributor role. The rules appear under **Analytics**, with names that start with "Sarab:". They run every hour.
Deploying a newer version updates the same rules.

To send the scanner's findings, point Sarab at the Linux machine that forwards your CEF logs:

```
sarab watch app.jsonl --syslog YOUR-CEF-FORWARDER:514 --allow-private
```

**Check it** with the [test events](../../docs/siem-validation.md#microsoft-defender-and-sentinel).

**Undo:** Analytics > Active rules, search for `Sarab:`, then disable or delete the rules. Deleting the deployment in
Azure does not remove them.

Not yet confirmed in a live Sentinel workspace: see [what has been tested](../README.md#what-has-been-tested).
