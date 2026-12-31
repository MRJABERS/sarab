# Sarab for Palo Alto Cortex XSIAM and XDR

| File | What it does | Needs |
|---|---|---|
| [correlation-rules.json](correlation-rules.json) | 12 rules on process events | the Cortex agent |
| [sarab-findings-rules.json](sarab-findings-rules.json) | 2 rules that turn `sarab watch` findings into alerts | the syslog step below, first |

**Import:** Detection Rules > Correlations > **Import**, then choose the file. The rules run every 10 minutes.

If your version refuses the file, use the API with a standard key. It takes the same rules (PowerShell):

```powershell
$rules = Get-Content correlation-rules.json -Raw -Encoding UTF8
$headers = @{ Authorization = $env:CORTEX_KEY; "x-xdr-auth-id" = $env:CORTEX_KEY_ID }
Invoke-RestMethod "https://api-YOURTENANT.xdr.REGION.paloaltonetworks.com/public_api/v1/correlations/insert" `
  -Method Post -Headers $headers -ContentType "application/json" -Body "{`"request_data`": $rules}"
```

**Scanner findings:** turn on the Syslog Collector of a Broker VM with the format CEF, then:

```
sarab watch app.jsonl --syslog YOUR-BROKER-VM:514 --allow-private
```

Cortex names the dataset after the sender, so the findings are in `mrjabers_sarab_raw`. Send one finding before
you import the second file, because a rule cannot use a dataset that does not exist yet.

**Check it** with the [test events](../../docs/siem-validation.md#cortex).

**Undo:** Detection Rules > Correlations, filter the name by `Sarab:`, select the rules, then disable or delete them.

The two web rules are not included, because the converter does not support web logs for Cortex.
Not yet confirmed in a live Cortex tenant: see [what has been tested](../README.md#what-has-been-tested).
