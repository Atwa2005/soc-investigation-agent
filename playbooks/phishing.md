# Phishing and Credential-Harvesting Triage

Use this guide for a reported message, mail security alert, suspicious attachment, or credential-harvesting signal. Preserve the original message and delivery context. A suspicious URL or sender alone does not prove that a user interacted with the message or that an account was compromised.

## Preserve and correlate

- Preserve the original message or safe export, full headers, message ID, delivery trace, sender authentication results, and recipient scope.
- Identify URLs and file hashes from the safe export. Do not click a link or open an attachment on a production endpoint to validate an alert.
- Correlate delivery, user report, click or download telemetry, endpoint events, identity sign-ins, MFA, and any OAuth grants using message, user, device, and session identifiers.
- Establish source coverage and time range for each query. Missing interaction events from an unqueried source do not establish that no interaction occurred.

## Validate and classify

- Distinguish spoofing or shared hosting from a delivered malicious message; review authentication and tenant-specific delivery evidence.
- Verify whether a recipient clicked, downloaded, submitted credentials, approved a consent prompt, or opened a payload using independent telemetry.
- Check whether any reported account activity is consistent with the user, device, and expected session. Keep the event as a lead while material interaction or impact evidence is missing.
- Reference the Evidence IDs that support each conclusion and state gaps in mail, endpoint, identity, or proxy coverage.

## Response considerations

- Preserve message and endpoint evidence before removal or quarantine where operationally appropriate.
- If malicious delivery or account misuse is confirmed, coordinate message containment and identity response with the incident lead and service owners.
- Any containment requires scoped human approval. This runtime records approvals but does not execute mail or account actions.
