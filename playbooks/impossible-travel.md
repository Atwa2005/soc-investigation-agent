# Impossible Travel Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Near-simultaneous sign-ins from locations that cannot reasonably be traversed.
- Distinct IP, device, user agent, or session identifiers across the locations.
- An alert based only on GeoIP despite known VPN, proxy, mobile carrier, or egress changes.

## First validation steps

1. Compare exact event times, authentication outcomes, session IDs, IP ownership, and device IDs.
2. Check corporate VPN, secure web gateway, mobile carrier, cloud egress, and GeoIP confidence.
3. Look for concurrent use and downstream actions; travel alert alone does not establish account compromise.

## Safe query

```kusto
IdentityEvents | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where UserPrincipalName =~ "{{user}}" | project TimeGenerated, IPAddress, Location, DeviceId, UserAgent, Result, SessionId | order by TimeGenerated asc
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Do not block an account on geolocation alone; validate with the user and network owner first.
- [ ] If an unauthorized session is confirmed, follow account-takeover containment and revoke the affected sessions.
- [ ] Preserve sign-in risk/context before adjusting location or conditional-access policies.

## Escalation criteria

- Concurrent sessions with materially different devices and confirmed sensitive actions.
- Privileged identity or cross-region activity tied to data access or control-plane changes.
- A trusted VPN or proxy explanation cannot account for one or more successful events.

## Evidence to preserve

- Original sign-in events, coordinates/GeoIP source and confidence, device and session identifiers.
- VPN/proxy egress mapping and user/network-owner confirmation.
- Follow-on actions and any session containment with approvals.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
