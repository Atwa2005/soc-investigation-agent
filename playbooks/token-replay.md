# Token Replay Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Same session or token family appears from a new device, network, or geography unexpectedly.
- Authentication records show use after credential reset or revocation, or a token from an unusual client.
- Resource access continues without an expected interactive sign-in.

## First validation steps

1. Use provider audit metadata and token/session identifiers; do not request, copy, decode, or replay bearer tokens.
2. Verify token audience, client/app, issuance and use times, device binding, and revocation status via approved logs.
3. Correlate resource access, conditional-access evaluation, and identity changes; distinguish refresh from replay.

## Safe query

```kusto
SessionEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | project TimeGenerated, SessionId, AppId, DeviceId, IPAddress, TokenIssuer, ConditionalAccessStatus, Result
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Revoke sessions/tokens using provider controls and incident approval; verify revocation through audit telemetry.
- [ ] Reset credentials and investigate refresh-token, app-grant, and device-registration paths.
- [ ] Do not test replay against live services or handle raw token values in notes or evidence summaries.

## Escalation criteria

- A session remains usable after verified revocation or unauthorized access is confirmed.
- Privileged or sensitive resource access, multiple identities, or suspected token theft from endpoints.
- Provider logs cannot establish token/session status and active access may persist.

## Evidence to preserve

- Token metadata only (never token secrets), session IDs, client/app IDs, device and IP context.
- Issuance, use, revocation, and resource audit records with UTC event times.
- Provider response-action records and sanitized before/after validation.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
