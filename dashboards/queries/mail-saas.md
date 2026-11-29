# Mail and SaaS Query Patterns

## Mailbox rule or forwarding changes

```kusto
MailAudit
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where Mailbox =~ "{{mailbox}}"
| where Operation has_any ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules")
| project TimeGenerated, Mailbox, UserId, Operation, Parameters, ClientIP, ResultStatus
```

## SaaS app consent and sensitive activity

```kusto
SaaSAudit
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where Actor =~ "{{user}}" and (ApplicationId =~ "{{app_id}}" or Operation has_any ("consent", "grant", "download", "export"))
| project TimeGenerated, Actor, ApplicationId, Operation, Resource, Result, SourceIP, CorrelationId
| order by TimeGenerated asc
```

Map app IDs and operation names to the SaaS audit schema; do not assume a grant was exercised without resource activity evidence.
