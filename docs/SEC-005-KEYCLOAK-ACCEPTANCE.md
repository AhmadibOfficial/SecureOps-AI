# SEC-005 — Keycloak staging federation: operator decision and acceptance

**Selected provider:** Keycloak for a separately controlled HTTPS staging identity service.
**Decision:** APPROVED BY OWNER ON 16 DECEMBER 2026 FOR ISOLATED STAGING ONLY. No actual realm, host, administrator, paid infrastructure, provider contract, client registration, live credentials, or production release is authorized by this decision.
**Release:** NO-GO.

## Provider rationale

Keycloak's OIDC realm endpoints place authorization, token and public JWKS resources under the same trusted issuer host. This fits SecureOps AI's pinned-endpoint policy. A separately operated staging realm can contain exclusively synthetic users. Running it still entails patching, audit, availability, backups, recovery, TLS and accountability. Compare this burden against a managed provider before final selection.

References:
- https://www.keycloak.org/securing-apps/oidc-layers
- https://www.keycloak.org/docs/latest/server_admin/
- https://openid.net/specs/openid-connect-core-1_0.html

## Proposed logical settings — no deployed service or real hostname

| Control | Proposed value or verification |
| --- | --- |
| Issuer | Exact HTTPS issuer from operator-verified realm discovery |
| Authorization URL | ISSUER/protocol/openid-connect/auth |
| Token URL | ISSUER/protocol/openid-connect/token |
| JWKS URL | ISSUER/protocol/openid-connect/certs, independently reviewed |
| Browser client | secureops-browser — proposed ID, not registered |
| Resource audience | secureops-api — proposed value, not registered |
| Grant | Authorization code with PKCE S256 |
| Browser callback | Exact HTTPS APP_HOST/api/v1/auth/oidc/callback |
| Access token | RS256 JWT, exact issuer and API audience, signed jti, bounded times |
| ID token | RS256 JWT, browser client audience, nonce, issuer, subject, bounded times |
| Users | Only synthetic users belonging to test organizations |

Keycloak may require an Audience mapper and default client scope to emit the API audience in access tokens. Do not infer aud or role from a default token. SecureOps AI obtains tenant identity and permissions from its own server-side membership database, never from unverified provider roles.

Both token types may omit the standard-optional not-before (nbf) claim; if present, the verifier still validates it. A signed jti remains required by SecureOps AI to support token revocation. A provider returning opaque tokens or incompatible audience/claim formats is NOT ACCEPTED until explicitly reviewed.

The current PKCE browser code uses a public client with a back-end code exchange that sends no client secret. The chosen provider client configuration must support this exact pattern. If confidential-client authentication is required, stop and revise the design under security review rather than bypassing provider policy.

## Offline public metadata and signing-key preflight (no identity-provider network access)

An operator independently retrieves the PUBLIC OIDC discovery JSON after verifying ownership of the issuer. Store it outside the source repository and without secrets. Only then run:

    python -m scripts.sec005_keycloak_metadata_preflight --metadata-file /approved/public-oidc-metadata.json --jwks-file /approved/public-jwks.json --issuer https://IDP_HOST/realms/APPROVED_STAGING_REALM

This validates the public metadata's exact issuer, realm endpoints, authorization-code response type, PKCE S256 and RS256 ID-token support. With `--jwks-file`, it also validates the independently retrieved PUBLIC signing keys: RSA-only, RS256-only, no private JWK fields, unique key IDs, and 2048-bit or stronger keys. It never downloads keys, runs a browser sign-in, or authorizes a live provider endpoint. Avoid publishing private infrastructure hostnames in shared CI logs.

## Live acceptance procedure — blocked pending approved hosting, configuration, and credential controls

1. Authorize Keycloak service ownership, isolated staging hosting, costs, software maintenance and security monitoring.
2. Approve the precise HTTPS issuer, registered browser client, API resource audience, exact callback, realm trust boundaries and PKCE-only grant policy. Disable implicit flow and wildcard callbacks.
3. Verify public realm discovery and signing keys using separately approved operator tools; record the operator-reviewed key-manifest digest and rotation overlap procedure.
4. Create only synthetic accounts across two unrelated test organizations. Seed membership by the approved out-of-band administrator path.
5. Verify access token and ID token independently: issuer, subject, audience, nonce, signed jti, temporal claims, RS256 signatures and approved key IDs.
6. Execute a complete browser sign-in: one-use state, S256 challenge/verifier, nonce, callback validation, cookie flags, CSRF, logout, replay denial, session expiry and revocation.
7. Test wrong audience, wrong issuer, tampered JWT, token replay, key replacement, unauthorized tenant access, lost session, concurrent logins and provider outage.
8. Inspect reverse proxy and telemetry output to ensure OAuth code/state, bearer tokens, cookies, session identifiers and customer data are not recorded.
9. Record sanitized test evidence and obtain independent security review. The automated synthetic CI suite is not live provider acceptance.
10. Obtain explicit owner permission before merge, production configuration, credential usage and deployment.

## Human authorization register

| Decision | Status | Evidence before acceptance |
| --- | --- | --- |
| Keycloak staging identity provider | APPROVED — OWNER, 16 DEC 2026 | Approval applies only to the provider selection for isolated staging |
| Staging infrastructure and administrator | NOT APPROVED | Ownership and security plan |
| Real issuer / realm / registered client | NOT PROVIDED | Verified provider configuration |
| TLS and callback allowlist | NOT VERIFIED | Domain and proxy review |
| Token audience, algorithms, claims | NOT VERIFIED | Synthetic real-issued token profile, no raw tokens shared |
| Provider privacy/support obligations | NOT VERIFIED | Operator assessment |
| Synthetic live federation | NOT RUN | Isolated staging acceptance log |
| Independent security assessment | PENDING | Review and sign-off |
| Merge / production release | NO-GO | Separate human authorization |

Do not automatically advance these human decisions based on a passing CI run.
