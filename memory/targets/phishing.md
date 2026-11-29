# Phishing Checklist

Confirm the authorized tenant, assets, time window, and actions before investigation. Treat each item as a prompt; an alert or pattern alone is not proof.

## Typical entry points
- User report, mail gateway alert, brand impersonation, malicious attachment/link.

## Key telemetry sources
- Mail trace and message audit; secure email gateway; DNS/proxy; endpoint; identity sign-in.

## Validation steps
- [ ] Preserve message headers and delivery trace; inspect sender authentication, URL/domain age context, and recipient scope.
- [ ] Use approved sandbox/static analysis; do not click links or open attachments on a production endpoint.
- [ ] Check click, download, credential submission, OAuth grant, and post-delivery mailbox/endpoint activity.

## False-positive traps
- Internal simulation, approved marketing/vendor mail, shared infrastructure, display-name spoofing without harmful delivery.

## Escalation signals
- Credential submission, payload execution, active account session, or multiple recipients with interaction.

## Evidence priorities
- Original message or safe export, headers, message ID, URL/hash indicators, trace and interaction events.
- Affected recipients, user confirmation, endpoint/identity follow-up, and response approvals.

## Related material

See the matching file in `playbooks/` when available and preserve evidence under the scoped case workspace.
