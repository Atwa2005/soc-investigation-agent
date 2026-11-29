# Suspicious PowerShell Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- Encoded, hidden, download, reflection, or unusual execution flags, especially from Office or browser parents.
- Unsigned script or command runs from a user-writable path with network or credential activity.
- PowerShell logging gaps, AMSI alerts, or unusual child processes around execution.

## First validation steps

1. Review process ancestry, command-line context, script block/module logs, signer, hash, host, and user.
2. Compare with management tooling, signed scripts, scheduled jobs, and software deployment activity.
3. Do not execute the command or retrieve remote payloads; use preserved telemetry and static analysis only.

## Safe query

```kusto
DeviceProcessEvents | where Timestamp between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where FileName in~ ("powershell.exe", "pwsh.exe") | where ProcessCommandLine has_any ("-enc", "-encodedcommand", "-nop", "downloadstring") | project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, SHA256
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] If malicious execution is supported, follow endpoint response policy to isolate the host and block known indicators.
- [ ] Preserve process memory or volatile state when required and available under responder procedure.
- [ ] Do not delete scripts, kill processes, or quarantine files before evidence capture unless immediate harm requires it.

## Escalation criteria

- Execution led to credential access, persistence, lateral movement, or data staging.
- The host is a privileged endpoint, server, or critical production system.
- Telemetry is disabled or tampered with during suspicious execution.

## Evidence to preserve

- Process tree, command line, hashes, signer, script logs, parent/child process events, and network metadata.
- Host/user context and baseline/admin tooling comparison.
- Acquisition, isolation, quarantine, or other response actions with timestamps and approvals.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
