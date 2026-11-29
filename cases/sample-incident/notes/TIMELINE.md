# Incident Timeline

Synthetic training timeline. Event and collection times are illustrative.

| Event time (UTC) | Original time / zone | Actor / asset | Event | Source and record ID | Confidence | Evidence path |
|---|---|---|---|---|---|---|
| 2026-10-29T09:17:03Z | 2026-10-29T09:17:03Z | demo.user@example.invalid / demo-laptop-01 | Risk-scored successful sign-in from documentation IP | Identity / SYN-1001 | High that the record says this; incident meaning needs correlation | ../evidence/events.jsonl |
| 2026-10-29T09:18:10Z | 2026-10-29T09:18:10Z | demo-laptop-01 | IP maps to approved test VPN egress | VPN inventory / SYN-1002 | High within fixture | ../evidence/events.jsonl |
| 2026-10-29T09:20:00Z | 2026-10-29T09:20:00Z | demo.user@example.invalid | No unusual mailbox rule or sensitive access found in supplied sample window | Mail audit / SYN-1003 | Limited to fixture coverage | ../evidence/events.jsonl |
