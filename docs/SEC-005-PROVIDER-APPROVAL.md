# SEC-005 — Identity provider authorization and live federation gate

**Decision state: KEYCLOAK APPROVED AS THE IDENTITY-PROVIDER CHOICE FOR ISOLATED STAGING (owner decision, 16 December 2026).** This approval does not authorize staging infrastructure, real issuer/client registration, credential use, provider terms, production deployment, or GitHub merges. No real issuer, client ID, token exchange, or provider resource has been verified or provisioned by this repository change.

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
   expiration, issued-at and optional not-before claims. A signed `jti` remains a SecureOps AI access-token requirement for revocation; it must be confirmed in the selected provider's token profile. Opaque access tokens are not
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

## Approved provider selection — Keycloak (isolated staging only)

- Keycloak is the approved technical provider for isolated staging. Use a dedicated staging realm with synthetic users and no real client/customer data. Hosting location, operator, cost, patching, recovery, security and service support remain subject to separate approval.
- The realm's public issuer and authorization/token/JWKS endpoints must be copied **exactly** from independently verified OpenID Provider metadata. Do not guess a real hostname or use self-asserted token headers for discovery.
- Keycloak's audience mapper/client scope must issue access tokens with the exact SecureOps API audience. The browser client is a separate OIDC client with a fixed redirect URI and PKCE S256.
- The browser verifier accepts signed ID tokens with or without the optional `nbf` claim, but validates it if present; the required nonce, signature, issuer, browser client audience, expiry, issued-at and subject checks are unchanged.
- API access tokens retain a required signed `jti` for server-side revocation. The provider's actual access-token type, audience format, TTL, subject and JTI must be checked with synthetic identities before authorization.
- Offline public metadata validation is implemented in `secureops/provider_contract.py`. It performs **no network requests** and is not a substitute for issuer/tenant ownership review.

Candidate provider metadata reference: https://www.keycloak.org/securing-apps/oidc-layers
Audience mapping reference: https://www.keycloak.org/docs/latest/server_admin/
OIDC ID Token normative claims: https://openid.net/specs/openid-connect-core-1_0.html

**Provider selected: YES, for isolated staging only. Real issuer, operational secrets, client registration, infrastructure, live federation, and release: NOT YET APPROVED OR VERIFIED.**
