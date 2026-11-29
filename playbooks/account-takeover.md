# Account Takeover Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Unfamiliar successful authentication, changed recovery details, or sessions from unexpected devices.
- Account activity shifts to mailbox access, app consent, cloud downloads, or privileged actions.
- Password reset or MFA changes precede suspicious activity.

## First validation steps

1. Build a UTC sequence from authentication and recovery through session creation and downstream actions.
2. Compare against user-confirmed activity and managed-device inventory; check for shared egress or travel context.
3. Review sessions, registered methods, OAuth grants, mailbox settings, and role changes read-only.

## Safe query

```kusto
IdentityEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | project TimeGenerated, EventType, Result, IPAddress, DeviceId, SessionId, CorrelationId | order by TimeGenerated asc
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Use the approved identity incident procedure to revoke sessions, reset credentials, and re-verify factors.
- [ ] Disable or restrict the account only when authorized and coordinated with the business owner.
- [ ] Remove unauthorized recovery methods, grants, or access after preserving their state and recording approvals.

## Escalation criteria

- Confirmed unauthorized session, sensitive data access, admin action, or continued access after reset.
- Multiple linked identities or tenants, privileged identity, or material business disruption.
- Evidence suggests persistence through tokens, factors, delegated access, or recovery channels.

## Evidence to preserve

- Authentication, recovery, session, grant, role, and application audit records with IDs and UTC times.
- Before/after account state, affected apps/data, user confirmation, and responder action approvals.
- Original exports and query definitions; redact tokens, personal data, and recovery codes.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
