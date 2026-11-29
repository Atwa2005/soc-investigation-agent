# Suspicious Login Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- New country, ASN, device, user agent, or access path inconsistent with the account baseline.
- Risky or unfamiliar sign-in followed by session creation, mailbox access, or sensitive app use.
- Repeated failures followed by success, or legacy authentication where policy prohibits it.

## First validation steps

1. Confirm the alert's account, tenant, event time, source IP, device, and authentication result.
2. Compare with the user's recent successful sign-ins and known travel, VPN, and managed-device context.
3. Check MFA result, conditional-access decision, token/session creation, and follow-on activity; distinguish event time from ingestion time.

## Safe query

```kusto
IdentityEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | project TimeGenerated, UserPrincipalName, IPAddress, Location, DeviceDetail, ResultType, AuthenticationRequirement, CorrelationId
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] If compromise is confirmed and authorized, revoke active sessions and require credential reset through the identity response process.
- [ ] Apply a temporary, scoped sign-in block or risk policy only with incident-lead approval and a recovery path.
- [ ] Check account recovery factors and privileged sessions; avoid locking out unrelated responders.

## Escalation criteria

- Successful unfamiliar sign-in with sensitive access, privilege, persistence, or data access.
- MFA bypass, recovery-factor change, or similar activity across multiple accounts.
- Telemetry gaps prevent confirming whether an active session remains valid.

## Evidence to preserve

- Raw sign-in and MFA records with event IDs, correlation IDs, UTC times, and collection time.
- Baseline comparison for device, location, ASN, and account behavior.
- Session revocation/reset approvals and before/after state; redact secrets and tokens.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
