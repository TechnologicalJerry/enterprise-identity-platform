# Phase 3 API Reference — RBAC, Mappings & SCIM 2.0

## Roles, Permissions & Mappings (`/api/v1`)

All endpoints require Bearer JWT / HTTP-only session cookie with the stated permission (or `x-platform-api-key`) and enforce tenant isolation.

- `GET /api/v1/permissions` _(identity.permissions.manage | identity.roles.assign | tenant.read)_ — List permission catalog.
- `GET /api/v1/auth/permissions` _(tenant.read)_ — Get caller's effective roles & permissions.
- `GET /api/v1/tenants/:tenantId/roles` _(identity.permissions.manage | identity.roles.assign)_ — List system & custom roles.
- `GET /api/v1/tenants/:tenantId/roles/:roleId` — Get role details & permissions.
- `POST /api/v1/tenants/:tenantId/roles` _(identity.permissions.manage)_ — Create custom tenant role.
- `PATCH /api/v1/tenants/:tenantId/roles/:roleId` _(identity.permissions.manage)_ — Update custom role (system roles protected).
- `DELETE /api/v1/tenants/:tenantId/roles/:roleId` _(identity.permissions.manage)_ — Delete custom role.
- `GET /api/v1/tenants/:tenantId/users/:userId/roles` _(identity.roles.assign | identity.users.read)_ — List user role assignments.
- `POST /api/v1/tenants/:tenantId/users/:userId/roles` _(identity.roles.assign)_ — Assign role (escalation-checked).
- `DELETE /api/v1/tenants/:tenantId/users/:userId/roles/:roleId` _(identity.roles.assign)_ — Remove manual role assignment.
- `POST|GET /api/v1/tenants/:tenantId/group-mappings` — Create/list external group-to-role mappings.
- `PATCH|DELETE /api/v1/tenants/:tenantId/group-mappings/:mappingId` — Update/delete group-to-role mapping.
- `POST|GET /api/v1/tenants/:tenantId/attribute-mappings` — Create/list identity attribute mappings.
- `PATCH|DELETE /api/v1/tenants/:tenantId/attribute-mappings/:mappingId` — Update/delete attribute mapping.

## SCIM Administration (`/api/v1`)

- `POST /api/v1/tenants/:tenantId/scim-tokens` _(identity.scim.manage)_ — Create SCIM bearer token (plaintext returned once).
- `GET /api/v1/tenants/:tenantId/scim-tokens` _(identity.scim.manage)_ — List SCIM tokens.
- `POST /api/v1/tenants/:tenantId/scim-tokens/:tokenId/revoke` _(identity.scim.manage)_ — Revoke SCIM token.
- `GET /api/v1/tenants/:tenantId/provisioning-history` _(identity.users.provision | identity.audit.read)_ — List provisioning history.

## SCIM 2.0 Service Provider (`/scim/v2`)

Content-Type: `application/scim+json`. Requires tenant-scoped `Authorization: Bearer eip_scim_...` for `/Users` and `/Groups`.

- Discovery: `GET /scim/v2/ServiceProviderConfig`, `GET /scim/v2/Schemas`, `GET /scim/v2/Schemas/:id`, `GET /scim/v2/ResourceTypes`, `GET /scim/v2/ResourceTypes/:id`.
- Users: `POST /scim/v2/Users`, `GET /scim/v2/Users`, `GET /scim/v2/Users/:id`, `PUT /scim/v2/Users/:id`, `PATCH /scim/v2/Users/:id`, `DELETE /scim/v2/Users/:id`.
- Groups: `POST /scim/v2/Groups`, `GET /scim/v2/Groups`, `GET /scim/v2/Groups/:id`, `PUT /scim/v2/Groups/:id`, `PATCH /scim/v2/Groups/:id`, `DELETE /scim/v2/Groups/:id`.
