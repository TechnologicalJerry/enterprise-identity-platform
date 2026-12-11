# Microsoft Entra ID SCIM 2.0 Provisioning Guide

## Endpoint & Authentication

- **Tenant URL:** `<PUBLIC_BASE_URL>/scim/v2` (for example, `https://auth.example.com/scim/v2`)
- **Secret Token:** Generate a tenant-scoped SCIM bearer token via `POST /api/v1/tenants/:tenantId/scim-tokens` (requires `identity.scim.manage` permission). Copy the `plainTextToken` immediately (shown once).
- **Test Connection:** Entra ID calls `GET /scim/v2/Users?filter=userName eq "<probe>"` or `/ServiceProviderConfig`.

## Supported Entra ID Capabilities

- User matching via `userName` or `externalId` (`GET /scim/v2/Users?filter=userName eq "..."`).
- User creation (`POST /scim/v2/Users`) including Enterprise User extension (`employeeNumber`, `organization`, `department`, `title`).
- User attribute updates & deactivation (`PATCH /scim/v2/Users/:id` with `active: false`, `PUT /scim/v2/Users/:id`).
- Group provisioning (`POST /scim/v2/Groups`) and incremental membership updates (`PATCH /scim/v2/Groups/:id` with `add`/`remove` `members`).
- Soft-delete (`DELETE /scim/v2/Users/:id`) with immediate session/refresh-token revocation and JIT reactivation block.

## Entra ID Notes

- Entra ID sends `Content-Type: application/scim+json`; `/scim/v2` parses and responds with `application/scim+json`.
- Map `displayName` of provisioned groups in `POST /api/v1/tenants/:tenantId/group-mappings` to assign internal RBAC roles automatically upon membership sync.
