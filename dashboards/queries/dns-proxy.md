# DNS and Proxy Query Patterns

## DNS lookups for a host

```kusto
DnsEvents
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where DeviceName =~ "{{device}}"
| where QueryName =~ "{{domain}}" or QueryName endswith ".{{domain}}"
| project TimeGenerated, DeviceName, QueryName, QueryType, ResponseCode, Answers, InitiatingProcess
| order by TimeGenerated asc
```

## Proxy requests to a destination

```kusto
ProxyEvents
| where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}}))
| where User =~ "{{user}}" and DestinationHost =~ "{{domain}}"
| project TimeGenerated, User, DeviceName, DestinationHost, URLCategory, Action, BytesSent, BytesReceived, RequestId
```

Use the destination host field where possible; avoid placing full URLs with query strings or tokens in shared notes.
