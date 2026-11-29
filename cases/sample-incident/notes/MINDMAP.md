# Incident Mindmap

All nodes below are synthetic and refer only to bundled training evidence.

## Assets and identities

- `demo.user@example.invalid` — sample user — evidence: `../evidence/events.jsonl`
- `demo-laptop-01` — device name in fixture; compliance is unverified — evidence: `../evidence/events.jsonl`
- `192.0.2.44` — documentation-only VPN egress IP — evidence: `../evidence/events.jsonl`

## Trust boundaries and telemetry

- Identity sign-in event — synthetic provider export — SYN-1001
- VPN inventory — synthetic managed egress map — SYN-1002
- Mail audit — synthetic follow-on check — SYN-1003

## Possible chain

| Starting fact | What it could enable | Proof needed | Stop condition | Evidence |
|---|---|---|---|---|
| Risk-scored sign-in | Potential account misuse | Device, egress, and follow-on activity correlation | Current records are self-asserting or scoped to fixture coverage; keep as a lead pending independent validation | `../evidence/events.jsonl` |

## Caveat chain (2026-10-31 re-verification)

| Starting fact | What it could enable | Proof needed | Stop condition | Evidence |
|---|---|---|---|---|
| `SYN-1002` asserts `approved_egress_match` with no CIDR membership, approver, or validity window | A forged or stale inventory row could exonerate a real takeover | Egress approval derived from the VPN owner's CIDR inventory, valid at event time | Approval resolves from source-of-truth range | `../queries/egress-and-followon-validation.kql` (query 2) |
| Sign-in record has no auth method / MFA result | MFA fatigue, legacy auth, or token replay stay untested | MFA + conditional-access result for the exact `CorrelationId` | Satisfied MFA, no legacy auth, single session | `../queries/egress-and-followon-validation.kql` (queries 1, 5) |
| Device name is present; no raw record establishes compliance | Unmanaged-device access treated as managed | MDM/EDR compliance attestation by device name | Attestation at/after sign-in time | `../queries/egress-and-followon-validation.kql` (query 3) |
| No records after 09:20:00Z | Persistence and data access unanswered, not disproven | Rule/mailbox/download query with explicit range | Zero rows over 24h | `../queries/egress-and-followon-validation.kql` (query 4) |

## Hypotheses and gaps

- Hypothesis: sign-in location alert is caused by approved VPN egress. SYN-1002 asserts the match; independent range membership is not established.
- Limitation: this fixture is not a substitute for a complete production telemetry review.
