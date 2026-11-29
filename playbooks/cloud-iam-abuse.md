# Cloud IAM Abuse Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Unexpected role, policy, trust, access key, service principal, or federation change.
- New principal assumes roles or accesses resources from unfamiliar context.
- Audit logging, guardrails, or identity protections are altered near suspicious access.

## First validation steps

1. Identify cloud account/subscription/project, principal, session issuer, API action, resource, and request ID.
2. Compare the change with approved infrastructure-as-code, deployment, and access-review records.
3. Trace the principal's preceding authentication and subsequent resource/API actions read-only.

## Safe query

```kusto
CloudAudit | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where Actor =~ "{{principal}}" | where Operation has_any ("CreateAccessKey", "AttachRolePolicy", "CreateRole", "UpdateAssumeRolePolicy") | project TimeGenerated, CloudAccount, Actor, Operation, Resource, SourceIP, UserAgent, RequestId, Result
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Preserve policy, role trust, and key metadata before changes; never copy secret key material into notes.
- [ ] Disable or rotate confirmed unauthorized credentials and reduce permissions through the cloud incident process.
- [ ] Protect audit retention and check for persistence in federation, automation, and alternate principals.

## Escalation criteria

- Administrative access, public exposure, logging changes, key creation, or cross-account trust is implicated.
- Sensitive data access, destructive operations, or control-plane persistence is supported by evidence.
- Multiple accounts/projects or shared cloud identity infrastructure are affected.

## Evidence to preserve

- Raw cloud audit events, request IDs, account/resource identifiers, actor/session issuer, and UTC times.
- Before/after IAM policy and trust configuration, excluding secret values.
- Change approvals, resource access trail, and credential remediation records.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
