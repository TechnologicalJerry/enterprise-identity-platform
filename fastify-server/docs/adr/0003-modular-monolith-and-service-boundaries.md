# ADR-0003: Modular Service Boundaries and Deployment Topology

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

## Context

The Enterprise Identity Platform encompasses distinct bounded contexts: API Gateway, Tenant & Domain Management, Identity & Authentication, Federation (OIDC/SAML), Authorization (RBAC), Provisioning (SCIM 2.0), Auditing, and Notifications. Running 8–10 separate Node.js processes in Phase 1 before those domains exist would create empty boilerplate shells and unnecessary network/deployment complexity.

## Decision

We adopt a **Modular Service-Based Architecture** organized as an npm Workspaces monorepo (`apps/*` and `packages/*`):

1. **Shared Cross-Cutting Packages (`packages/*`):**
   - `@eip/shared-kernel`, `@eip/config`, `@eip/logger`, `@eip/tenant-context`, `@eip/validation`, `@eip/database`, `@eip/security`, `@eip/event-contracts`, `@eip/testing`.
2. **Logical Bounded-Context Services (`apps/*`):**
   - Each domain service (starting with `apps/tenant-service` in Phase 1) strictly implements Clean Architecture (`domain/`, `application/`, `infrastructure/`, `presentation/`, `module.ts`, `app.ts`, `server.ts`).
   - Services expose a composable Fastify `module.ts` plugin so `apps/api-gateway` can host them in-process during early phases while preserving strict boundary isolation (communication only via application ports/contracts and domain events), AND each service provides `app.ts` + `server.ts` so it can be deployed as an independent microservice whenever scaling or isolation demands it.
3. **Incremental Service Activation:**
   - Phase 1: `apps/api-gateway` + `apps/tenant-service`.
   - Phase 2: `apps/identity-service` + `apps/federation-service`.
   - Phase 3: `apps/authorization-service` + `apps/provisioning-service`.
   - Phase 4: `apps/audit-service` + `apps/notification-service` + outbox relay worker.

## Consequences

- Avoids premature distributed-monolith RPC boilerplate while enforcing hard Clean Architecture boundaries between domains.
- Enables seamless extraction of any service into an independently scaled container using its standalone `server.ts` entrypoint.
