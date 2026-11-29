# Data Exfiltration Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Unusual volume, type, or timing of downloads, exports, archive creation, or API reads.
- Transfers to unfamiliar destinations, cloud storage, personal accounts, or removable media.
- Data staging or compression follows account takeover or privileged access.

## First validation steps

1. Establish what data was accessed, by whom, through which authorized session, and whether transfer completed.
2. Compare volume and destination against business workflows, backups, sync clients, and approved integrations.
3. Use metadata and DLP/audit logs first; avoid opening or copying sensitive content beyond approved minimum proof.

## Safe query

```kusto
DataAccessEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | summarize Events=count(), Bytes=sum(BytesTransferred) by Resource, Destination, Application | order by Bytes desc
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Preserve transfer, access, and DLP metadata before blocking; coordinate with privacy, legal, and incident command.
- [ ] Revoke the implicated session or integration and apply scoped egress controls only after approval.
- [ ] Do not delete staged files or contact external recipients without incident-lead direction.

## Escalation criteria

- Regulated, customer, credential, or material business data may have left controlled systems.
- Ongoing transfer, broad collection, extortion indicators, or multiple affected tenants is observed.
- Legal, privacy, contractual, or regulator notification thresholds may apply.

## Evidence to preserve

- Source records of accessed objects, counts/bytes, time range, destination, app, and actor.
- DLP/proxy/network records, event IDs, and validated business baseline.
- Data classification and scope notes without unnecessary sensitive payload copies.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
