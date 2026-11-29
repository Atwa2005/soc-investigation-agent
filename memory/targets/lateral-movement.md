# Lateral Movement Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Unusual remote logon, peer-to-peer admin protocol, new service/task, credential alert.

## Key telemetry sources
- Endpoint auth/process/network telemetry; Windows/Linux auth; EDR; firewall and remote-access logs.

## Validation steps
- [ ] Map source account/host to destination hosts with exact event and process lineage.
- [ ] Compare against admin, deployment, backup, and service-account baselines and maintenance windows.
- [ ] Confirm ownership and authorization before pivoting to additional hosts.

## False-positive traps
- Software distribution, vulnerability scanners, approved remote support, backup orchestration.

## Escalation signals
- Privileged destination, credential theft, execution on multiple hosts, critical segment access.

## Evidence priorities
- Paired source/destination auth records, process tree, network events, device IDs, UTC timeline.
- Admin baseline, affected host owner, and response/containment approvals.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
