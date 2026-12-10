# Multi-Tenant PostgreSQL Row-Level Security (RLS)

## Role Separation

- **`eip_migrator`** (schema owner): Runs SQL migrations (`npm run db:migrate`) via `DATABASE_MIGRATION_URL`. Owns tables and RLS policies.
- **`eip_app`** (runtime role): Used by `DATABASE_URL` in API Gateway and services. Created with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`.

## Transaction-Local Context

Every tenant-scoped repository query runs inside `TenantDatabaseContext.withTenant(context, fn)`, which opens a transaction and executes:

```sql
SELECT
  set_config('app.access_scope', 'tenant', true),
  set_config('app.current_tenant_id', '<tenant-uuid>', true);
```

Because `is_local = true`, settings apply strictly to the current transaction and cannot leak across `pg.Pool` connections.

## Fail-Closed Policies

- If `app.access_scope` is unset and `app.current_tenant_id` is empty, `app_current_tenant_uuid()` returns `NULL` and all policies evaluate to `false` (0 rows returned; writes fail with PostgreSQL `42501` insufficient_privilege).
- `domain_lookup` scope is restricted by RLS on `tenant_domains` to `SELECT` rows where `status = 'VERIFIED'`.
