# ADR-0006: Session, Cookie, and Token Architecture

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 2 — Identity, Authentication & Enterprise SSO

## Context

The platform must support both browser-based enterprise SSO / Next.js frontend flows and programmatic API clients while preventing session fixation, token theft replay, and CSRF attacks.

## Decision

1. **Password Hashing:** Use **Argon2id** (`argon2` library) with OWASP-recommended parameters (`memoryCost: 65536` KiB, `timeCost: 3`, `parallelism: 1`).
2. **Server-Side Sessions (`user_sessions` + Redis cache):** Every authentication (local or federated) generates a fresh UUID `sessionId` (session fixation prevention) stored in PostgreSQL and mirrored in Redis for fast revocation checks.
3. **Short-Lived JWT Access Tokens (`jose`):**
   - Signed with HS256 (or asymmetric key in Phase 4 rotation) via `jose`, carrying `sub`, `tid` (tenantId), `sid` (sessionId), `auth_method`, `mfa`, `iss`, and `aud`.
   - Default TTL: 15 minutes (`900s`).
   - Verified on every request against signature, expiration, issuer, audience, session revocation status, and user active status.
4. **Opaque Refresh Tokens with Rotation & Reuse Detection (`refresh_tokens`):**
   - Cryptographically random 256-bit opaque tokens stored strictly as SHA-256 hashes, grouped under `token_family_id`.
   - Every refresh consumes the current token (`used_at`) and issues a new rotated token.
   - Presenting an already-used refresh token triggers **reuse detection**: the entire `token_family_id` and parent `user_session` are immediately revoked and a `TOKEN_REFRESH_REUSE_DETECTED` audit event is recorded.
5. **Dual Cookie + Bearer Transport:**
   - Access token (`eip_access_token`) and refresh token (`eip_refresh_token`) are issued as `HttpOnly`, `SameSite=Lax`, `Secure` (in production / HTTPS) cookies, alongside JSON token metadata for API clients.
   - Cookie-authenticated state-changing requests validate `Origin`/`Referer` against `CORS_ORIGINS` (CSRF defense) or require explicit bearer authentication.

## Consequences

- Compromised refresh tokens are detected on next use and terminate the entire session family.
- User deactivation or session revocation invalidates active access immediately via Redis/session checks.
