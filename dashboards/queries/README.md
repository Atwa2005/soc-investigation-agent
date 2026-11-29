# Reusable Query Library

These short KQL-style patterns support triage across common telemetry families. Adapt table names, field names, status values, and time syntax to the deployed product. Add an explicit tenant or asset filter and bounded UTC time window before running. Queries are read-only; no sample performs containment or changes detection configuration.

| Family | Starting point |
|---|---|
| SIEM | [Authentication and alert pivots](siem.md) |
| EDR | [Process and device activity](edr.md) |
| Identity logs | [Sign-ins and MFA](identity.md) |
| Cloud audit | [Control-plane changes](cloud-audit.md) |
| DNS / Proxy | [Name resolution and web access](dns-proxy.md) |
| Mail / SaaS | [Mailbox and app activity](mail-saas.md) |
| Endpoint / process telemetry | [Process lineage and prevalence](endpoint-process.md) |

Replace every `{{...}}` placeholder. Avoid broad tenant-wide searches unless authorized and operationally safe. Preserve the exact adapted query and query ID with case evidence.
