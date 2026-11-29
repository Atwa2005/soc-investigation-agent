# OAuth Consent and Application Grant Review

Use this guide for unexpected application consent, delegated permission grants, or service principal changes. Treat consent records as signals; verify the granting identity, application, permissions, tenant policy, and resulting access before assigning impact.

## Preserve and correlate

- Preserve the original identity-provider audit event, application and service-principal IDs, granting user, client IP, timestamp, consent type, and exact permission scopes.
- Correlate the grant with sign-in, MFA, conditional-access, application ownership, and change-management records for the same actor and time window.
- Resolve application IDs to verified publisher, owner, registration age, redirect URIs, and credential history from tenant inventory.
- Search for later token issuance and application activity using the same principal, app, scopes, and session identifiers.

## Validate and classify

- Check whether the grant matches an approved onboarding or change request and whether the recorded approver is independently verified.
- Distinguish admin consent from user consent and compare scopes with the application's documented business function.
- Treat missing token or application audit coverage as unknown; absence of events in an unqueried source is not evidence of no use.
- Require source records to support each finding. Keep a grant as a lead until the actor, application, permissions, and follow-on access are corroborated.

## Response considerations

- Preserve grant and application evidence before changing permissions or credentials.
- If unauthorized access is confirmed, coordinate with the identity and application owners to revoke grants or tokens and review affected data access.
- Any containment action requires an explicit, scoped approval and service-owner coordination. This runtime records approvals but does not execute containment.
