# Suspicious Admin Activity Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Unexpected administrative API action, policy change, audit/logging update, or emergency access.

## Key telemetry sources
- Cloud and identity audit; PAM; admin workstation EDR; change management and ticket records.

## Validation steps
- [ ] Verify principal, role, session issuer, resource, request ID, result, and approval.
- [ ] Compare with admin schedule, known automation identity, change ticket, and baseline peer behavior.
- [ ] Inspect downstream effects and telemetry health without repeating the action.

## False-positive traps
- Approved maintenance, deployment automation, incident response activity, break-glass workflow.

## Escalation signals
- Changes to logging, identity, network guardrails, encryption, backups, or production access.

## Evidence priorities
- Raw API/admin event, request/correlation ID, session context, ticket/approval, before/after state.
- Admin endpoint and authentication evidence, plus any scoped response action.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
