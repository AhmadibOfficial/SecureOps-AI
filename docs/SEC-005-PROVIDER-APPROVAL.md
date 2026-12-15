# SEC-005 — Identity provider authorization and live federation gate

**Decision state: NOT APPROVED.** No real issuer, client ID, token exchange,
production credentials, or paid provider resource has been approved by this
repository change. This document is the explicit human approval record.

## Operator decisions that must be captured privately

1. Verify the organization-approved identity provider, tenant/realm, signing
   policy, audited administrator ownership, support agreement and DPA.
2. Confirm precise HTTPS issuer and pinned authorization and token endpoints.
   The current implementation requires endpoints on the issuer's hostname.
   Token-controlled redirects, key URLs, discovery and proxy settings are denied.
3. Register a browser client with the exact HTTPS callback path
   /api/v1/auth/oidc/callback. Permit authorization-code flow with PKCE S256;
   prohibit implicit grants and wildcard redirect URIs.
4. Confirm the provider issues RS256 JWT access tokens with exact API audience
   and separate RS256 ID tokens with client ID audience, nonce, subject,
   expiration, issued-at and not-before claims. Opaque access tokens are not
   supported by the current verifier.
5. Review how signing keys are published, approved, monitored, rotated and
   distributed. Existing manual replacement/revision support is per process,
   not a complete multi-host operational control plane.
6. Ensure a trusted external runtime secret manager provides the OIDC browser
   HMAC secret; this must not be available to coding agents, committed to Git,
   printed, copied into chat, or reused from the identity provider.
7. Verify client data handling, model-provider data retention, contractual
   controls, breach response, identity lifecycle, recovery and audit privacy.
   No-training terms and zero retention are distinct assurances.
8. Approve a staging-only integration test plan with synthetic accounts,
   issuer-controlled test credentials, callback/proxy log redaction and
   independent security review.

## Engineering verification already possible offline

The CI suite can exercise bound login state, one-time database consumption,
PKCE S256 verifier/challenge, nonce-checked signed ID tokens, separate API
audience validation, revocation and cross-tenant denial, secure cookies,
CSRF and logout, without actual provider access.

These checks demonstrate local behavior only. Browser support for any
specific identity provider and end-to-end identity federation remain
unverified until operator approvals and live acceptance evidence exist.

## Operational limitations

- Callback uses standard code query parameters. An HTTPS reverse proxy or
  observability product must remove or redact the OAuth code and state from
  access logs, error traces, analytics and URLs captured in screenshots.
- The browser callback currently returns JSON with an in-memory CSRF token
  for a trusted UI integration. Final UX, navigation and accessibility review
  remains outstanding.
- The one-time login-state store and session store are SQLite backed; all
  replicas of an eventual multi-host deployment need coordinated shared state
  or a reviewed migration.
- Secure cookies require HTTPS, proper reverse proxy configuration, and
  a fixed trusted Host header. No wildcard or dynamic redirect URI.
- External provider token revocation, controlled signing-key refreshing,
  auditable multi-replica rollout and real service-backed resilience tests
  remain unverified.

**Release status:** NO-GO pending human review and explicit approval.
