# Security Model

## Core Security Controls (Phase 1)

1. **Multi-Tenant Isolation (Defense in Depth):**
   - **Presentation Boundary:** Control-plane endpoints require `PLATFORM_ADMIN_API_KEY` validated with constant-time comparison (`crypto.timingSafeEqual`). Any supplied `x-tenant-id` header must match the verified `:tenantId` route parameter or is rejected with `403 TENANT_ISOLATION_VIOLATION`.
   - **Application Boundary:** Repositories require a `TrustedTenantContext` constructed only from verified sources.
   - **Database Boundary:** PostgreSQL `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` are enabled on `tenants`, `tenant_settings`, and `tenant_domains`. Runtime connections use `eip_app` (`NOSUPERUSER NOBYPASSRLS`). Queries outside `withTenant(...)` / `withPlatformScope(...)` / `withDomainLookupScope(...)` fail closed.
2. **Domain Ownership Verification:**
   - Cryptographically random 192-bit verification tokens (`randomBytes(24)`).
   - Constant-time TXT record comparison (`timingSafeEqual`).
   - Partial unique index `uq_tenant_domains_verified_domain` guarantees at most one tenant can hold a `VERIFIED` domain at the database level.
   - Public domain resolution (`/api/v1/domains/resolve`) queries under `domain_lookup` RLS scope, which exposes only `VERIFIED` domains belonging to `ACTIVE` tenants.
3. **Secrets & Logging Hygiene:**
   - OpenBao integration via `SecretsManagerPort` (`OpenBaoClientAdapter`) for centralized secret storage.
   - Pino redacts `authorization`, `cookie`, `x-platform-api-key`, `x-vault-token`, `password`, `clientSecret`, `privateKey`, `token`, `secret`, and `verificationToken`.
4. **HTTP Hardening:**
   - `@fastify/helmet`, strict `@fastify/cors` origin list, and `@fastify/rate-limit`.
