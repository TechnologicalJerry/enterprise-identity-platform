# Development Roadmap

The backend is implemented sequentially across five phases:

1. **Phase 1 — Backend Foundation, Architecture & Multi-Tenancy** _(Completed — pending review)_
   - npm Workspaces, strict TypeScript, ESLint/Prettier, Vitest, Clean Architecture, Fastify gateway, PostgreSQL + Drizzle + RLS, Redis, OpenBao foundation, Docker Compose, Tenant lifecycle & settings, DNS TXT domain verification & resolution.
2. **Phase 2 — Identity, Authentication & Enterprise SSO** _(Planned)_
   - Users, password hashing, sessions, cookies, token rotation, email-first SSO routing, OIDC + PKCE, SAML 2.0 SP, Microsoft Entra ID, Okta, ADFS adapters, OpenBao secret storage for IdP credentials.
3. **Phase 3 — Authorization, SCIM & User Provisioning** _(Planned)_
   - RBAC, permissions, group-to-role & attribute mapping, JIT provisioning, SCIM 2.0 Users/Groups/PATCH/filtering/pagination, deactivation & session revocation.
4. **Phase 4 — Security, Event-Driven Architecture & Audit Management** _(Planned)_
   - Full OpenBao rotation & policies, RabbitMQ + Transactional Outbox + DLQ + idempotent consumers, centralized audit service, notification service, security hardening.
5. **Phase 5 — Backend Verification & Production Readiness** _(Planned)_
   - Full E2E, cross-tenant & protocol conformance tests, production Docker/runbooks, OpenAPI & frontend integration guide for `react-client/`.
