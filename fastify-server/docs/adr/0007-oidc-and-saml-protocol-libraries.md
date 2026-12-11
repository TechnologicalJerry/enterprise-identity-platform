# ADR-0007: OIDC and SAML 2.0 Protocol Libraries and SSRF Controls

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 2 — Identity, Authentication & Enterprise SSO

## Context

Phase 2 requires production-grade OAuth 2.0 / OpenID Connect (Authorization Code + PKCE S256, OIDC Discovery, JWKS verification, UserInfo, logout) and SAML 2.0 Service Provider (SP metadata, signed AuthnRequest, XML signature/assertion validation, `InResponseTo`, replay protection, SLO) without implementing custom protocol or cryptographic primitives.

## Decision

1. **OIDC / OAuth 2.0:** Use **`openid-client` (v6)** backed by `oauth4webapi` for Discovery, Authorization Code + PKCE (`S256`), `state`/`nonce` validation, ID token verification, JWKS caching/rotation, UserInfo, and RP-initiated logout, paired with **`jose`** for OIDC back-channel `logout_token` JWT verification.
2. **SAML 2.0 Service Provider:** Use **`@node-saml/node-saml` (v5)** with `wantAssertionsSigned: true`, `wantAuthnResponseSigned: true`, `ValidateInResponseTo.always` (for SP-initiated SSO), `rejectReplayedAssertions: true` backed by an atomic Redis/memory `CacheProvider`, and `fast-xml-parser` (with entity expansion disabled) for IdP metadata XML inspection.
3. **SSRF Protection:** All outbound discovery/metadata/JWKS URLs are validated before network calls (`assertSafeExternalUrl`), requiring HTTPS (outside explicit local test overrides) and rejecting loopback, RFC 1918 private, link-local (`169.254.0.0/16`), and multicast DNS/IP targets.
4. **Secret Storage:** OAuth client secrets and SAML SP private keys are stored in **OpenBao** (KV v2) via `SecretsManagerPort` and never stored in PostgreSQL or returned in API responses.

## Consequences

- Established security libraries handle XML canonicalization, RSA/ECDSA signature verification, and JWT/OIDC claim checks.
- External IdP endpoints cannot be abused to probe internal network metadata services.
