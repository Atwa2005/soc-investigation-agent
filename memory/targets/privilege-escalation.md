# Privilege Escalation Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Unexpected role/group/policy change, just-in-time activation, new privileged identity.

## Key telemetry sources
- Identity audit; cloud control-plane logs; privileged access management; change/ticket system.

## Validation steps
- [ ] Confirm actor, target, permission scope, duration, request/approval, and previous state.
- [ ] Correlate with subsequent admin actions and expected automation or break-glass procedures.
- [ ] Check logging/control changes and affected resources without changing permissions.

## False-positive traps
- Approved access review, deployment-as-code, temporary on-call elevation, break-glass use.

## Escalation signals
- Tenant/global admin access, unauthorized sensitive action, logging tampering, or repeated elevation.

## Evidence priorities
- Role/policy snapshots, audit IDs, request and approval record, actor/session, follow-on actions.
- Approved containment and verified before/after permissions.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
