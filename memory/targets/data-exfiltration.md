# Data Exfiltration Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- Large or unusual download/export, outbound transfer, archive staging, DLP or cloud alert.

## Key telemetry sources
- SaaS/cloud object audit; DLP; proxy/DNS/firewall; endpoint; mail and API logs.

## Validation steps
- [ ] Quantify metadata (objects, bytes, time, destination, actor) and data classification.
- [ ] Compare with normal sync, backup, analytics, and approved partner workflows.
- [ ] Establish whether access and transfer completed; minimize handling of sensitive content.

## False-positive traps
- Scheduled backup/sync, analytics export, migration, approved bulk data processing.

## Escalation signals
- Regulated or sensitive content, ongoing transfer, external destination, broad collection, extortion.

## Evidence priorities
- Object IDs/counts/bytes, time range, actor/app, destination, DLP and network records.
- Classification, baseline explanation, original query/output, and privacy/legal coordination.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
