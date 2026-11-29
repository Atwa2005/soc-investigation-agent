# Detecting Network Discovery Activity

This is a defensive detection and response checklist for telemetry that may show network or directory discovery. Do not run scans or probes as part of this playbook. Confirm the authorized tenant, assets, time window, and actions before investigating. An alert or pattern alone is not proof.

## Telemetry signals

- Unusual host or domain enumeration, directory queries, port or service discovery, repeated resource listing.

## Key telemetry sources

- DNS; network/firewall; endpoint process; identity directory; cloud inventory/audit.

## Validation steps

- [ ] Identify initiating account, device, and process; distinguish inventory tooling from interactive activity.
- [ ] Bound activity by time, destination count, protocol, and successful access; correlate with the change window.
- [ ] Check whether discovery activity preceded authentication, privilege change, or data access.

## False-positive traps

- Approved vulnerability scanning, CMDB sync, monitoring discovery, and IT inventory tasks.

## Escalation signals

- Discovery from a compromised endpoint or account, targeting of identity or backups, and linked intrusion activity.

## Evidence priorities

- Preserve bounded queries, process lineage, DNS/network events, target count, source identity, and device.
- Verify scanner or automation ownership and correlate later activity.

## Related material

Use the matching playbook when available and preserve evidence under the scoped case workspace.
