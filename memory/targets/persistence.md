# Persistence Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- New scheduled task/service/startup item, mailbox rule, app credential, federation or cloud automation.

## Key telemetry sources
- Endpoint configuration/process telemetry; identity audit; cloud/SaaS changes; configuration management.

## Validation steps
- [ ] Record mechanism, creator, scope, execution context, timestamps, and approved change owner.
- [ ] Check related authentication and execution events across affected systems.
- [ ] Inspect existing records read-only; do not execute, reboot, or remove as a validation test.

## False-positive traps
- Managed software updates, approved login scripts, monitoring agents, backup and deployment tasks.

## Escalation signals
- Security control tampering, privileged persistence, multiple systems, or persistence surviving recovery.

## Evidence priorities
- Before-state configuration, audit/process records, hashes/paths, and change history.
- Removal approval, after-state, and verification record when response occurs.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
