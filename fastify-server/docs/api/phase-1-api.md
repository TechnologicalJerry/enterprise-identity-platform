# Phase 1 API Reference

All endpoints under `/api/v1` return the standard envelope (`{ success: true, data, meta }` or `{ success: false, error, meta }`). Interactive OpenAPI documentation is available at `GET /docs`.

## System Endpoints

- `GET /health` — Liveness probe.
- `GET /ready` — Readiness probe across PostgreSQL, Redis, and OpenBao.

## Tenant Endpoints (Requires `x-platform-api-key` or `Authorization: Bearer`)

- `POST /api/v1/tenants` — Create tenant and default settings.
- `GET /api/v1/tenants` — List tenants (`page`, `pageSize`, optional `status`).
- `GET /api/v1/tenants/:tenantId` — Get tenant and settings.
- `PATCH /api/v1/tenants/:tenantId` — Update tenant `name` / `organizationName`.
- `POST /api/v1/tenants/:tenantId/status` — Transition tenant lifecycle status.
- `PATCH /api/v1/tenants/:tenantId/settings` — Update authentication & session policy settings.

## Domain Management Endpoints

- `POST /api/v1/tenants/:tenantId/domains` _(Admin)_ — Register company domain and generate DNS TXT challenge (`_eip-verification.<domain>`).
- `GET /api/v1/tenants/:tenantId/domains` _(Admin)_ — List domains for tenant.
- `POST /api/v1/tenants/:tenantId/domains/:domainId/verify` _(Admin)_ — Verify ownership via DNS TXT lookup (`setAsPrimary` optional).
- `POST /api/v1/tenants/:tenantId/domains/:domainId/revalidate` _(Admin)_ — Revalidate DNS TXT ownership for a verified domain.
- `POST /api/v1/tenants/:tenantId/domains/:domainId/challenge` _(Admin)_ — Regenerate DNS TXT verification challenge token.
- `DELETE /api/v1/tenants/:tenantId/domains/:domainId` _(Admin)_ — Delete domain association.
- `GET /api/v1/domains/resolve?domain=...` or `?email=...` _(Public Gateway Lookup)_ — Resolve verified domain to active tenant metadata.
