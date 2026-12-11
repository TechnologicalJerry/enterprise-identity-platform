# Okta SCIM 2.0 Provisioning Guide

## Endpoint & Authentication

- **SCIM 2.0 Base URL:** `<PUBLIC_BASE_URL>/scim/v2`
- **Unique identifier field for users:** `userName` (email)
- **Authentication Mode:** HTTP Header (`Authorization: Bearer <plainTextToken>`) created via `POST /api/v1/tenants/:tenantId/scim-tokens`.

## Supported Okta Capabilities

- **Create Users:** `POST /scim/v2/Users`
- **Update User Attributes:** `PUT /scim/v2/Users/:id` and `PATCH /scim/v2/Users/:id`
- **Deactivate Users:** `PATCH /scim/v2/Users/:id` (`active: false`) — revokes active sessions, refresh tokens, and permission cache, and sets `scim_deactivated_at` so JIT SSO cannot auto-reactivate the user.
- **Push Groups:** `POST /scim/v2/Groups`, `GET /scim/v2/Groups`, `PUT /scim/v2/Groups/:id`, `PATCH /scim/v2/Groups/:id`, `DELETE /scim/v2/Groups/:id`.
- **Filtering & Pagination:** `filter` (`eq`, `ne`, `co`, `sw`, `ew`, `pr`, `and`, `or`, `not`), `startIndex`, `count`.
