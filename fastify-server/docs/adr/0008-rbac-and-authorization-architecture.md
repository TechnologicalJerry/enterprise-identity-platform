# ADR-0008: RBAC, Granular Permissions & Privilege Escalation Prevention

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 3 — Authorization, SCIM 2.0 & User Provisioning

## Context

The platform requires both platform-level and tenant-level Role-Based Access Control (RBAC), custom tenant roles, granular permission checks (`requirePermission`, `requireRole`, `requireAnyPermission`, `requireAllPermissions`), external group-to-role mapping, and strict privilege escalation prevention.

## Decision

1. **Permission-Centric RBAC:** Roles are named collections of granular permissions stored in PostgreSQL (`permissions`, `roles`, `role_permissions`, `user_roles`). Business logic checks permission keys (e.g., `identity.users.create`) rather than hardcoded role names.
2. **System vs. Custom Roles:**
   - Platform roles (`platform-super-admin`, `platform-admin`) have `tenant_id = NULL` and `is_system = true`.
   - Tenant system roles (`organization-admin`, `security-admin`, `identity-admin`, `application-manager`, `regular-user`) are seeded as `is_system = true` templates and cannot be mutated or deleted by tenants.
   - Tenants can create, update, and delete custom roles (`is_system = false`, `scope = 'TENANT'`).
3. **Assignment Source Isolation:** `user_roles` tracks `assignment_source` (`MANUAL`, `JIT_GROUP_MAPPING`, `SCIM_GROUP_MAPPING`, `JIT_DEFAULT`) and `source_mapping_id`. External group membership changes reconcile only roles owned by those mapping sources, never removing manually assigned roles.
4. **Privilege Escalation Prevention:** Actors cannot assign roles or create/update roles with permissions outside their own effective permission set, nor assign platform-scoped roles inside tenant scope.
5. **Fastify Guards + Use-Case Enforcement:** Reusable Fastify `preHandler` guards evaluate effective permissions (cached in Redis with immediate invalidation on role/membership/status changes) while use cases independently enforce ownership and escalation invariants.

## Consequences

- Authorization decisions are deny-by-default and auditable.
- User deactivation immediately revokes sessions and clears authorization permission caches.
