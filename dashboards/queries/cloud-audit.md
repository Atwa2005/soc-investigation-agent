# Cloud Audit Query Patterns

## IAM and audit configuration changes

```kusto
CloudAudit
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where Actor =~ "{{principal}}"
| where Operation has_any ("Create", "Update", "Attach", "Add", "Put", "AssumeRole")
| project TimeGenerated, CloudAccount, Actor, Operation, Resource, SourceIP, UserAgent, RequestId, Result
| order by TimeGenerated asc
```

This is a discovery pattern; operation names vary by provider. Add a resource/account predicate before broad use and confirm against provider-native audit records.

## Resource access by principal

```kusto
CloudDataAccess
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where Principal =~ "{{principal}}" and Resource has "{{resource_prefix}}"
| summarize Operations=count(), Bytes=sum(BytesTransferred) by Operation, Resource, SourceIP, bin(TimeGenerated, 1h)
```
