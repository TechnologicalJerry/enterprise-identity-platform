# ADR-0009: SCIM 2.0 Architecture & Provisioning Precedence

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 3 — Authorization, SCIM 2.0 & User Provisioning

## Context

Enterprise IAM requires RFC 7643/7644 compliant SCIM 2.0 provisioning alongside JIT federation provisioning and manual administration. Conflicting updates across SCIM, JIT, and manual administration must follow explicit precedence rules to prevent unauthorized account reactivation or privilege drift.

## Decision

1. **Dedicated Provisioning Service (`apps/provisioning-service`):** Implements SCIM 2.0 Users, Groups, PATCH, Discovery (`/Schemas`, `/ResourceTypes`, `/ServiceProviderConfig`), safe parameterized filter parsing, and SCIM bearer token management with Clean Architecture boundaries.
2. **SCIM Bearer Token Authentication:** Tokens (`eip_scim_<random>`) are shown once at creation, stored strictly as SHA-256 hashes in `scim_tokens`, and bind `TrustedTenantContext` strictly from the verified token record.
3. **Provisioning Precedence Rules:**
   - **Deactivation Precedence:** Users deactivated via SCIM (`active: false` or `DELETE /scim/v2/Users/:id`, recording `scim_deactivated_at`) **cannot** be automatically reactivated via JIT authentication. Reactivation requires an explicit SCIM `active: true` or authorized admin action.
   - **Attribute Ownership:** SCIM updates authoritative directory fields (`displayName`, `givenName`, `familyName`, `department`, `jobTitle`, `employeeId`, `organization`, `externalId`, `status`), while external attributes from JIT/SCIM can never overwrite `tenantId`, `id`, `passwordHash`, or bypass RBAC role checks.
4. **Safe Filter & Atomic PATCH:** SCIM filters are parsed via a bounded recursive-descent AST and compiled into parameterized Drizzle SQL predicates (never raw SQL interpolation). SCIM PATCH validates and applies operations atomically inside a single transaction.

## Consequences

- Microsoft Entra ID and Okta SCIM workflows map cleanly onto standard `/scim/v2` endpoints.
- Idempotency keys (`Idempotency-Key`) and `externalId` matching prevent duplicate provisioning under concurrent retries.
