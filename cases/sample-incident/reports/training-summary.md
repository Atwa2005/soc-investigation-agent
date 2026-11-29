# Training Summary: Synthetic Sign-In Alert

## Disposition

The supplied fixture supports a **lead pending independent validation**. The inventory event asserts an approved VPN egress match, while the fixture has no source-of-truth CIDR result or device-compliance attestation. The mail event is a statement scoped to the fixture, not proof of complete mailbox or post-event coverage. This is not a finding about a real account or environment.

## Evidence and limits

See `../evidence/events.jsonl` and the linked analyst notes. The sample demonstrates how to preserve and correlate a sign-in alert with identity, inventory, and a limited mail-audit statement. Production disposition requires source-of-truth egress validation, device attestation, and session and post-event coverage.

## Actions

No containment or external action was taken.
