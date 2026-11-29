# Suspicious OAuth Consent Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- New app consent, unexpected scopes, publisher change, service principal or delegated grant.

## Key telemetry sources
- Identity app audit; consent/grant records; service principal inventory; SaaS sign-in and API audit.

## Validation steps
- [ ] Record app/client ID, publisher, verified domain, grant type, actor, scopes, tenant, and timestamp.
- [ ] Compare against approved app catalog, change ticket, owner, and observed sign-in/API use.
- [ ] Assess effective access from the granted scopes; do not authorize or exercise new permissions to test.

## False-positive traps
- Approved enterprise app rollout, tenant admin consent workflow, vendor scope update, app rename.

## Escalation signals
- High-impact mail/files/directory scopes, unknown publisher, broad tenant grant, or observed data access.

## Evidence priorities
- Consent/grant object and app metadata, scopes, actor, approval, sign-ins, and API audit events.
- Before/after grant state and revocation record; never store client secrets or access tokens.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
