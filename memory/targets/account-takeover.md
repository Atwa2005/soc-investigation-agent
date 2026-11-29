# Account Takeover Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Risky sign-in, user report, password/MFA change, suspicious app or mailbox activity.

## Key telemetry sources
- Identity provider sign-ins and audit; MFA/recovery; endpoint; mail/SaaS; cloud audit.

## Validation steps
- [ ] Sequence sign-in, recovery/factor changes, session, and downstream actions in UTC.
- [ ] Verify device/network context and account-owner activity through a known contact path.
- [ ] Review grants, delegates, forwarding, role changes, and sensitive resource access read-only.

## False-positive traps
- VPN or egress change, managed-device re-registration, legitimate travel, service-desk recovery.

## Escalation signals
- Unauthorized session or sensitive access; privileged identity; persistence or multiple linked accounts.

## Evidence priorities
- Raw auth/recovery/session events, affected apps/resources, user confirmation, and state changes.
- Query IDs, correlation IDs, approved session/credential response and validation.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
