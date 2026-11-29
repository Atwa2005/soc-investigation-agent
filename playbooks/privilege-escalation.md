# Privilege Escalation Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Unexpected role, group, policy, or entitlement assignment or elevation event.
- Self-service or delegated elevation outside an approved request or change window.
- New privileged principal, service identity, credential, or control-plane grant.

## First validation steps

1. Identify the actor, target, role, scope, approval, duration, and exact before/after permissions.
2. Correlate identity provider, cloud control-plane, ticket/change records, and subsequent privileged actions.
3. Check just-in-time activation and break-glass procedures before classifying the change.

## Safe query

```kusto
CloudAudit | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where Operation has_any ("Add role assignment", "Add member to role", "Activate eligible role") | project TimeGenerated, Actor, Target, Role, Scope, Operation, Result, CorrelationId
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Preserve role and membership state, then remove unauthorized elevation through approved identity/cloud workflow.
- [ ] Disable exposed credentials or revoke sessions only with owner approval and a recovery plan.
- [ ] Review dependent automation and service identities before changing shared roles.

## Escalation criteria

- Global, tenant, production, security, or data-plane administrative access is implicated.
- Unauthorized privilege was used to alter logging, identity, policy, or sensitive data.
- Elevation persists, recurs, or spans multiple accounts or control planes.

## Evidence to preserve

- Role assignment and approval records; actor, target, scope, duration, and correlation IDs.
- Before/after permissions and follow-on privileged API events.
- Containment approval, exact change records, and relevant raw audit exports.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
