# EDR Query Patterns

## Process tree for a device and account

```kusto
DeviceProcessEvents
| where Timestamp between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where DeviceName =~ "{{device}}" and AccountName =~ "{{account}}"
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

Review lineage and signer/hash context in the EDR console. Do not execute recovered commands or payloads.

## Outbound connections from a process

```kusto
DeviceNetworkEvents
| where Timestamp between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where DeviceName =~ "{{device}}" and InitiatingProcessSHA256 =~ "{{sha256}}"
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine
```
