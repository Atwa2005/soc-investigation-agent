# Cloud Abuse Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Unexpected IAM changes, suspicious API calls, resource exposure, new keys, unusual region/service.

## Key telemetry sources
- Cloud audit/control plane; identity/federation; cloud network flow; storage access; posture/configuration history.

## Validation steps
- [ ] Confirm account/project/subscription and principal/session issuer; review action, resource, region, and result.
- [ ] Compare IAM/configuration with approved IaC and identify resource access or changes after the event.
- [ ] Check logging retention, key metadata, network exposure, and cross-account trust read-only.

## False-positive traps
- Autoscaling, deployment, scheduled policy enforcement, region failover, approved security automation.

## Escalation signals
- Public sensitive data, admin credential creation, cross-account trust, destructive action, log tampering.

## Evidence priorities
- Raw audit/request IDs, principal and resource identifiers, policy snapshots, network/data access records.
- Change history, approved remediation, and sanitized before/after state; exclude secret material.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
