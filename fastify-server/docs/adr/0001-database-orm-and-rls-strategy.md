# ADR-0001: Database ORM and PostgreSQL Row-Level Security (RLS) Strategy

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

## Context

The Enterprise Identity Platform requires strict multi-tenant data isolation enforced at both the application layer and PostgreSQL database layer using Row-Level Security (RLS). We evaluated PostgreSQL access options for Node.js/TypeScript:

1. **Prisma ORM**
2. **Drizzle ORM + `pg` (`node-postgres`)**
3. **Kysely + `pg`**

Key evaluation criteria:

- Transaction-scoped session variable injection (`SET LOCAL` / `set_config(..., true)`) for PostgreSQL RLS under connection pooling.
- Ability to enforce `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with a dedicated non-superuser runtime role (`eip_app`) separated from the schema-owning migration role (`eip_migrator`).
- Clean separation between domain/application layers and persistence infrastructure (Clean Architecture + Repository pattern).
- Predictable SQL generation, explicit transaction boundaries, and version-controlled SQL migrations.

## Decision

We selected **Drizzle ORM (`drizzle-orm`)** backed by **`pg` (`node-postgres`)** and version-controlled SQL migrations (managed via `drizzle-kit` and explicit SQL migration scripts for PostgreSQL roles, extensions, and RLS policies).

### Rationale

- **Transaction-local RLS alignment:** Drizzle wraps `pg` transactions directly (`db.transaction(async (tx) => ...)`), allowing our `TenantDatabaseContext` to execute `SELECT set_config('app.current_tenant_id', $1, true)` and `SELECT set_config('app.access_scope', 'tenant', true)` cleanly on the exact transaction connection before any query executes.
- **No hidden query engine overhead:** Unlike Prisma's binary/WASM query engine, Drizzle executes standard parameterized SQL over `pg.Pool` with minimal latency and full control over `FOR UPDATE`, partial unique indexes, and PostgreSQL-native error codes.
- **Fail-closed RLS design:**
  - `eip_migrator` owns tables and runs migrations.
  - `eip_app` is a `NOSUPERUSER NOBYPASSRLS` runtime role.
  - All tenant-scoped tables enable `FORCE ROW LEVEL SECURITY`.
  - Queries without a verified `app.current_tenant_id` (or explicit `platform` control-plane scope) fail closed (0 rows returned, writes rejected).
- **Clean Architecture isolation:** Drizzle schemas and client types remain strictly inside `@eip/database` and service `infrastructure/repositories/`, never leaking into `domain/` or `application/`.

## Consequences

- SQL migrations must explicitly define and test RLS policies alongside schema changes.
- All tenant-scoped repository operations must accept a `TenantContext` and execute inside `withTenantTransaction(...)`.
- Integration tests must connect as `eip_app` (non-superuser) to verify real RLS enforcement.
