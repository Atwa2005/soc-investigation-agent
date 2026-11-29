# Mailbox Rule Abuse Playbook

> Use only within the incident's authorized scope. The query is a read-only KQL-style template: replace placeholders, bound the UTC window, and map field names to the local schema. Do not treat an alert or query match alone as proof.

## Signals to look for

- New or changed inbox rules that forward, redirect, delete, mark read, or hide messages.
- External forwarding or suspicious rules targeting finance, security, or password-reset messages.
- Mail access from an anomalous session preceding rule creation.

## First validation steps

1. Confirm rule creator, creation time, rule actions, destination, scope, and whether the owner recognizes it.
2. Review mailbox audit, sign-in/session, delegate, forwarding, and message trace records for the same window.
3. Check for benign migration, help-desk, shared-mailbox, or approved automation changes.

## Safe query

```kusto
MailAudit | where TimeGenerated between (datetime({{start_utc}}) .. datetime({{end_utc}})) | where Mailbox =~ "{{mailbox}}" | where Operation has_any ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules") | project TimeGenerated, Mailbox, UserId, Operation, Parameters, ClientIP, ResultStatus
```

Run read-only. Filter to the approved tenant and account/device, use the narrowest useful window, and preserve the exact query and query ID with results.

## Containment checklist

- [ ] Preserve rule configuration and audit evidence before disabling or deleting a confirmed malicious rule.
- [ ] Remove unauthorized external forwarding and review delegates using approved change controls.
- [ ] If linked to takeover, coordinate session revocation and account recovery with the identity owner.

## Escalation criteria

- Rule hides security, financial, or recovery messages, or forwards sensitive content externally.
- Multiple mailboxes or privileged users are affected.
- Unauthorized sends, data exposure, or continued rule recreation is observed.

## Evidence to preserve

- Rule properties and audit events before and after response, including actor and client IP.
- Forwarding destination, affected message IDs/trace results, mailbox and identity sign-ins.
- Change ticket, owner confirmation, timestamps, and preserved raw exports.

## References

See `dashboards/queries/` for reusable source-family patterns and `memory/targets/` for incident-class validation and false-positive prompts.
