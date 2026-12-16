# Implementation Progress

## Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

- **Phase Number:** 1
- **Phase Name:** Backend Foundation, Architecture & Multi-Tenancy
- **Implementation Status:** Completed (Approved)
- **Verification Status:** Build, TypeScript check, ESLint, Prettier, and Phase 1 tests passed.

## Phase 2 — Identity, Authentication & Enterprise SSO

- **Phase Number:** 2
- **Phase Name:** Identity, Authentication & Enterprise SSO
- **Implementation Status:** Completed (Approved)
- **Verification Status:** Build, TypeScript check, ESLint, Prettier, and Phase 2 tests passed.

## Phase 3 — Authorization, SCIM 2.0 & User Provisioning

- **Phase Number:** 3
- **Phase Name:** Authorization, SCIM 2.0 & User Provisioning
- **Implementation Status:** Implemented (awaiting review before Phase 4)
- **Completed Functionality:**
  - `apps/authorization-service` (Clean Architecture): Platform-level (`platform-super-admin`, `platform-admin`) and tenant-level (`organization-admin`, `security-admin`, `identity-admin`, `application-manager`, `regular-user`) system roles, custom tenant roles, 22 granular permissions, Redis-backed effective permission cache & invalidation, privilege escalation prevention.
  - Reusable Fastify authorization guards (`requirePermission`, `requireAnyPermission`, `requireAllPermissions`, `requireRole`) in `@eip/validation`, applied across all Phase 1, Phase 2, and Phase 3 protected APIs with authorization denial auditing.
  - External group-to-role mapping (`group_role_mappings`) preserving manual assignments and ignoring missing group claims; identity attribute mapping (`attribute_mappings`) with allowlisted target fields and safe transforms.
  - Completed JIT provisioning in `apps/identity-service` with SCIM deactivation precedence (SCIM-deactivated users cannot be auto-reactivated via JIT) and permission cache invalidation on user disable.
  - `apps/provisioning-service` (Clean Architecture): RFC 7643/7644 SCIM 2.0 Users, Groups, atomic PATCH engine, bounded AST-based parameterized SCIM filter parser, attribute projection, Discovery (`/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`), SCIM bearer token management (single-display plaintext, SHA-256 hash), `Idempotency-Key` support, and `provisioning_history`.
  - PostgreSQL migrations `0005` & `0006` with `FORCE ROW LEVEL SECURITY` and least-privilege `eip_app` grants.
  - ADRs `0008` & `0009` and SCIM integration guides for Microsoft Entra ID and Okta.
- **Pending Functionality:**
  - Full RabbitMQ transactional outbox, retry/DLQ workers, centralized `audit-service`, `notification-service`, and production OpenBao rotation/hardening (Phase 4).
  - Live external SCIM provisioning verification against Microsoft Entra ID and Okta tenants.
- **Known Limitations:**
  - Docker daemon was unavailable in this environment, so live PostgreSQL migration execution (`0005`–`0006`) and live Redis caching against running containers remain pending Docker startup.
  - Entra ID and Okta SCIM provisioning have not been executed against live cloud tenants.
- **Verification Status:**
  - Build, TypeScript check, ESLint, Prettier, and Phase 1–3 unit, protocol, authorization, isolation, and deprovisioning tests verified after final edit.
