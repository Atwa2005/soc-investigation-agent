# Identity Log Query Patterns

## Sign-ins for one identity

```kusto
SigninLogs
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where UserPrincipalName =~ "{{user}}"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, DeviceDetail, AppDisplayName, ResultType, ConditionalAccessStatus, CorrelationId
| order by TimeGenerated asc
```

Check exact success and conditional-access code meanings in the tenant's identity provider.

## MFA prompts and factor changes

```kusto
IdentityAuditEvents
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where UserPrincipalName =~ "{{user}}"
| where Activity has_any ("MFA", "authentication method", "security info")
| project TimeGenerated, UserPrincipalName, Activity, Result, Actor, IPAddress, CorrelationId
| order by TimeGenerated asc
```
