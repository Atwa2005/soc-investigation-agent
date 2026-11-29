# Persistence Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- New startup item, scheduled task, service, login script, mailbox rule, app credential, or cloud automation.
- Configuration change survives sign-out, reboot, credential reset, or expected deployment rollback.
- New privileged identity, token/federation path, or sensor/logging suppression.

## First validation steps

1. Identify persistence mechanism, creator, creation time, scope, execution context, and owner/change record.
2. Compare endpoint, identity, cloud, SaaS, and deployment telemetry to distinguish authorized management activity.
3. Do not trigger, execute, reboot, or remove the mechanism to test it; inspect existing telemetry and configuration safely.

## Safe query

```kusto
PersistenceEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where DeviceName =~ "{{device}}" or AccountName =~ "{{account}}" | project TimeGenerated, DeviceName, AccountName, Mechanism, Name, Path, Creator, Action, Result
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Preserve the configuration and owner context before disabling or removing a confirmed unauthorized mechanism.
- [ ] Coordinate endpoint or identity containment with incident command and recovery owners.
- [ ] Check for alternate persistence paths before declaring eradication; verify through approved telemetry.

## Escalation criteria

- Persistence enables privileged access, survives credential rotation, or affects security controls.
- Multiple hosts/accounts or a control-plane identity are affected.
- Mechanism is actively executing, destructive, or threatens backups/recovery.

## Evidence to preserve

- Configuration snapshot, hash/path/identity metadata, creator, timestamps, and related execution logs.
- Change-management baseline and linked authentication/process/cloud events.
- Removal or disablement approval, before/after state, and verification record.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
