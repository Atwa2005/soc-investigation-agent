# Endpoint and Process Telemetry Patterns

## Process prevalence by hash

```kusto
DeviceProcessEvents
| where Timestamp between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where SHA256 =~ "{{sha256}}"
| summarize Devices=dcount(DeviceId), Accounts=dcount(AccountName), FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by FileName, SHA256, FolderPath
```

## Script interpreter activity

```kusto
DeviceProcessEvents
| where Timestamp between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where FileName in~ ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "bash", "sh")
| where DeviceName =~ "{{device}}"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

Treat prevalence as context, not a verdict. Preserve the exact query and compare with approved software and administration activity.
