# SIEM Query Patterns

These KQL-style examples use generic field names. Add an approved tenant filter and narrow UTC window before running.

## Authentication failures followed by success

```kusto
IdentityEvents
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where UserPrincipalName =~ "{{user}}"
| summarize Failures=countif(Result !in ("Success", "0")), Successes=countif(Result in ("Success", "0")) by UserPrincipalName, IPAddress, bin(TimeGenerated, 15m)
```

Use to prioritize a bounded review. Validate provider result-code semantics and inspect raw events before drawing a conclusion.

## Alert and entity history

```kusto
SecurityAlert
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where Entities has "{{entity}}"
| project TimeGenerated, SystemAlertId, AlertName, Severity, ProductName, Entities
| order by TimeGenerated asc
```

Map `Entities` to the product's structured entity field when possible; string matching can miss or overmatch.
