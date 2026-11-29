# MFA Fatigue Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- A burst of denied or timed-out MFA prompts, followed by an approval or successful sign-in.
- Prompt activity outside the user's normal schedule or alongside password reset/recovery events.
- Prompts targeting several users from a shared source or automation pattern.

## First validation steps

1. Confirm prompt count, method, disposition, target account, source, and whether the user initiated any requests.
2. Correlate the first prompt through the final authentication and resulting session; verify clocks and duplicate events.
3. Contact the user through a known channel using the incident process; do not ask them to share codes.

## Safe query

```kusto
MFAEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | project TimeGenerated, UserPrincipalName, AuthenticationMethod, Result, IPAddress, CorrelationId | order by TimeGenerated asc
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Ask the user to deny unexpected prompts and report the event; do not send further test prompts.
- [ ] If acceptance or compromise is confirmed, revoke sessions and follow the approved credential and factor-reset process.
- [ ] Temporarily restrict the affected account or factor only with an owner-approved recovery plan.

## Escalation criteria

- An unrecognized prompt was approved or led to a successful session.
- The same pattern is active against multiple identities or privileged accounts.
- A factor was added, removed, or reset without a verified user request.

## Evidence to preserve

- Full prompt sequence with result, method, IP, device, correlation IDs, and UTC timestamps.
- User confirmation captured with contact channel and time, without collecting authentication secrets.
- Related sign-in, reset, and session records plus approved response actions.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
