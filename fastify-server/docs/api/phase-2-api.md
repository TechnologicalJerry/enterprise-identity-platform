# Phase 2 API Reference — Identity, Authentication & Enterprise SSO

All endpoints are served under `/api/v1` and documented in Swagger UI (`GET /docs`).

## User & Audit Management (Requires `x-platform-api-key`)

- `POST /api/v1/tenants/:tenantId/users` — Create user (optional password hashed with Argon2id).
- `GET /api/v1/tenants/:tenantId/users` — List tenant users.
- `GET /api/v1/tenants/:tenantId/users/:userId` — Get user profile and linked external identities.
- `PATCH /api/v1/tenants/:tenantId/users/:userId` — Update user profile or password.
- `POST /api/v1/tenants/:tenantId/users/:userId/status` — Activate/disable/delete user (revokes all active sessions on disable/delete).
- `POST /api/v1/tenants/:tenantId/users/:userId/external-identities` — Link external identity subject.
- `GET /api/v1/tenants/:tenantId/audit-events` — Query tenant authentication/identity audit logs.

## Authentication & Sessions

- `POST /api/v1/auth/local/login` — Local email/password login (`tenantId` or `tenantSlug`), sets `eip_access_token` + `eip_refresh_token` HttpOnly cookies and returns token payload.
- `POST /api/v1/auth/token/refresh` — Rotates refresh token (with family-revocation reuse detection).
- `POST /api/v1/auth/logout` _(Bearer/Cookie)_ — Revokes current session and clears cookies.
- `GET /api/v1/auth/me` _(Bearer/Cookie)_ — Returns authenticated user and session context.
- `GET /api/v1/auth/sessions` _(Bearer/Cookie)_ — Lists user's sessions.
- `POST /api/v1/auth/sessions/:sessionId/revoke` _(Bearer/Cookie)_ — Revokes a specific session.

## Identity Providers & Enterprise SSO

- `POST /api/v1/tenants/:tenantId/identity-providers` _(Admin)_ — Configure OIDC/SAML IdP (secrets written to OpenBao, never returned).
- `GET /api/v1/tenants/:tenantId/identity-providers` _(Admin)_ — List tenant IdPs.
- `GET /api/v1/tenants/:tenantId/identity-providers/:providerId` _(Admin)_ — Get IdP config (secrets redacted).
- `PATCH /api/v1/tenants/:tenantId/identity-providers/:providerId` _(Admin)_ — Update IdP config, domain bindings, or rotate OpenBao secrets.
- `DELETE /api/v1/tenants/:tenantId/identity-providers/:providerId` _(Admin)_ — Delete IdP and OpenBao secret.
- `POST /api/v1/tenants/:tenantId/identity-providers/:providerId/test` _(Admin)_ — Test OIDC discovery or SAML metadata connectivity (SSRF-guarded).
- `POST /api/v1/auth/sso/discover` — Email-first SSO discovery (`strategy: SSO | LOCAL | UNKNOWN`).
- `POST /api/v1/auth/sso/initiate` — Initiate OIDC (PKCE S256) or SAML AuthnRequest flow.
- `GET /api/v1/sso/oidc/:providerId/callback` — OIDC Authorization Code callback.
- `GET /api/v1/sso/oidc/:providerId/logout` — Build OIDC RP-initiated logout URL.
- `POST /api/v1/sso/oidc/:providerId/backchannel-logout` — Verify `logout_token` and revoke sessions.
- `GET /api/v1/sso/saml/:providerId/metadata` — SAML 2.0 SP metadata XML.
- `POST /api/v1/sso/saml/:providerId/acs` — SAML 2.0 Assertion Consumer Service.
- `GET|POST /api/v1/sso/saml/:providerId/slo` — SAML 2.0 Single Logout.
