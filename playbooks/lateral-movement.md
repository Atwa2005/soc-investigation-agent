# Lateral Movement Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- One account or host authenticates to multiple peers unusually or uses remote execution/admin protocols.
- New remote service, scheduled task, share access, or process chain appears after initial access.
- Credential use differs from the user's or host's baseline.

## First validation steps

1. Build a source-to-destination timeline from authentication, EDR process, network, and remote-service telemetry.
2. Compare with approved admin tools, deployment systems, maintenance windows, and service-account patterns.
3. Confirm host ownership and incident scope before querying or isolating additional systems.

## Safe query

```kusto
EndpointAuthEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where AccountName =~ "{{account}}" or SourceDeviceName =~ "{{device}}" | project TimeGenerated, AccountName, SourceDeviceName, DestinationDeviceName, LogonType, AuthenticationPackage, Result
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Coordinate endpoint isolation with incident command and system owners; preserve volatile evidence where feasible.
- [ ] Restrict compromised credentials or remote admin paths in a scoped, reversible way after approval.
- [ ] Avoid broad network blocks that can interrupt recovery or safety-critical operations.

## Escalation criteria

- Movement reaches privileged hosts, identity infrastructure, backups, or critical systems.
- Credential dumping, unauthorized remote execution, or multiple affected segments is supported by telemetry.
- Containment could disrupt critical operations or evidence collection.

## Evidence to preserve

- Source and destination auth events, process lineage, network connections, host IDs, and UTC times.
- Approved admin/deployment baselines and host-owner validation.
- Isolation or credential action records and preserved volatile evidence notes.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
