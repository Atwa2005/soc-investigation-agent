# Context Ledger

## Scope and authority

- Incident / ticket: TRAINING-001 (synthetic)
- Tenant / organization: example.invalid training fixture
- Authorized assets and data: bundled synthetic records only
- Exclusions: all live systems and external targets
- Authorized actions and limits: read the bundled records; no network or response actions
- Time zone / investigation window: UTC; 2026-10-29 09:00–09:30
- Incident lead / contact: training exercise
- Callback domain: none
- Credentials / secrets: none

## Activity log

| Timestamp (UTC) | Surface / account | Query or action | Result / confidence | Evidence path | Next step / deferral |
|---|---|---|---|---|---|
| 2026-10-29T09:22:00Z | Identity / demo.user@example.invalid | Reviewed synthetic sign-in event SYN-1001 | Successful sign-in is a risk signal; not proof of takeover | evidence/events.jsonl | Compare device and VPN context |
| 2026-10-29T09:24:00Z | VPN inventory / demo-laptop-01 | Compared source IP and device with synthetic inventory event SYN-1002 | SYN-1002 asserts an approved egress match; no source-of-truth CIDR proof or device attestation is present | evidence/events.jsonl | Validate against independent VPN and MDM/EDR sources |
| 2026-10-29T09:27:00Z | Mail audit / demo.user@example.invalid | Reviewed synthetic follow-on check SYN-1003 | The fixture states no unusual rule or access in its limited coverage; this is not a complete negative query | evidence/events.jsonl | Obtain bounded mailbox, session, and post-event telemetry |
| 2026-10-31T00:00:00Z | Fixture re-verification / demo.user@example.invalid | Re-read evidence/events.jsonl (sha256 880673434278af79…), compared SYN-1001/1002/1003, assessed false-positive closure | LEAD / MEDIUM pending independent validation; no confirmed finding; source-coverage and device/session caveats remain | notes/TRIAGE-2026-10-31.md | Keep open pending the listed validation; no live system in scope |
