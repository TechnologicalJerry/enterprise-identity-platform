# Service Boundaries

Per [ADR-0003](../adr/0003-modular-monolith-and-service-boundaries.md), services are organized by bounded context rather than arbitrary technical layers:

| Service                      | Bounded Context                                                                        | Phase   | Status      |
| ---------------------------- | -------------------------------------------------------------------------------------- | ------- | ----------- |
| `apps/api-gateway`           | Edge gateway, security middleware, Swagger, health/readiness, routing                  | Phase 1 | Implemented |
| `apps/tenant-service`        | Organizations, tenants, lifecycle, settings, DNS domain verification                   | Phase 1 | Implemented |
| `apps/identity-service`      | Users, profiles, local auth, sessions, refresh token rotation, email-first SSO routing | Phase 2 | Planned     |
| `apps/federation-service`    | OIDC, SAML 2.0 SP, Microsoft Entra ID, Okta, ADFS adapters                             | Phase 2 | Planned     |
| `apps/authorization-service` | RBAC, granular permissions, external group-to-role & attribute mapping                 | Phase 3 | Planned     |
| `apps/provisioning-service`  | SCIM 2.0 Users/Groups, JIT provisioning, lifecycle deprovisioning                      | Phase 3 | Planned     |
| `apps/audit-service`         | Centralized security/admin audit ingestion & tenant-scoped querying                    | Phase 4 | Planned     |
| `apps/notification-service`  | Asynchronous email verification, invitations, security notifications                   | Phase 4 | Planned     |

## Cross-Cutting Shared Packages (`packages/*`)

- `@eip/shared-kernel` — `Entity`, `AggregateRoot`, `ValueObject`, `AppError` hierarchy, `RequestContext`, `ApiSuccessResponse` / `ApiErrorResponse`.
- `@eip/config` — Zod environment validation (`baseEnvSchema`, `loadConfig`).
- `@eip/logger` — Pino logger factory with AsyncLocalStorage correlation mixin and secret redaction.
- `@eip/tenant-context` — `TrustedTenantContext` immutable boundary object and AsyncLocalStorage helpers.
- `@eip/validation` — Common Zod schemas, `fastify-type-provider-zod` integration, and `registerFastifyCoreFoundation`.
- `@eip/database` — `pg.Pool` + Drizzle ORM client, `TenantDatabaseContext` (`withTenant`, `withPlatformScope`, `withDomainLookupScope`), SQL migrations.
- `@eip/security` — Node `crypto` helpers, Redis client/health check, `SecretsManagerPort` and `OpenBaoClientAdapter`.
- `@eip/event-contracts` — Strongly typed domain/integration event envelopes and event constants.
- `@eip/testing` — Shared test doubles (e.g., `InMemoryDnsResolver`).
