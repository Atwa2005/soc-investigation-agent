# General Security Event Triage

Use when deterministic routing finds no incident-class phrase. This is an analyst checklist, not a verdict.

## First validation

- Confirm event source, tenant, UTC time range, actor, affected asset, and rule or record identifier.
- Compare raw event fields with normalized fields and check for missing or delayed telemetry.
- Pivot only within the authorized case scope and preserve the exact query and result IDs.

## Safe next steps

- Correlate identity, endpoint, network, cloud, and SaaS records where the incident context supports it.
- Record benign explanations and evidence gaps; a lack of records in an unqueried source is not a clean result.
- Escalate suspected active compromise, privileged access, data exposure, or a control-plane change.

## Evidence

Preserve raw records, source and query provenance, timestamps and time zone, Evidence IDs, and analyst limitations.
