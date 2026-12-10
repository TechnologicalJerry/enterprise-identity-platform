# Enterprise Identity Platform — Backend Architecture Overview

## Architectural Style

The `fastify-server` backend implements a **Modular Service-Based Clean Architecture** packaged inside a single **npm Workspaces** monorepo (`apps/*` and `packages/*`).

- **API Gateway (`apps/api-gateway`)**: Fastify v5 edge entrypoint handling TLS/proxy headers, Helmet security headers, CORS, rate limiting, request correlation (`x-request-id`, `x-correlation-id`), centralized error serialization, OpenAPI/Swagger documentation (`/docs`), liveness/readiness probes (`/health`, `/ready`), and versioned API routing (`/api/v1`).
- **Bounded-Context Services (`apps/*`)**: Each domain service follows Clean Architecture with strict inward dependency direction:
  - `domain/` — Pure entities, aggregate roots, value objects, domain services, domain events, and repository ports (zero dependency on Fastify, Drizzle, Redis, or external services).
  - `application/` — Use cases, DTO mappers, and external port interfaces (`DnsResolverPort`, `TokenGeneratorPort`).
  - `infrastructure/` — Drizzle ORM repositories backed by PostgreSQL RLS (`TenantDatabaseContext`), external adapters (`NodeDnsResolverAdapter`), and explicit DI container (`container.ts`).
  - `presentation/` — Thin Fastify controllers, Zod schemas (`fastify-type-provider-zod`), pre-handler middleware, and routes.
  - `module.ts` / `app.ts` / `server.ts` — Composable Fastify module for gateway hosting AND standalone service entrypoint for independent deployment.

## Technology Stack

- **Runtime & Language:** Node.js (`>=22`), TypeScript (`strict: true`, `NodeNext` ESM)
- **HTTP & Validation:** Fastify v5, `fastify-type-provider-zod`, Zod v4, `@fastify/swagger`, `@fastify/swagger-ui`
- **Security Middleware:** `@fastify/helmet`, `@fastify/cors`, `@fastify/rate-limit`
- **Persistence & Multi-Tenancy:** PostgreSQL 17, Drizzle ORM (`drizzle-orm`), `pg`, PostgreSQL `FORCE ROW LEVEL SECURITY`
- **Caching & Rate Limit Store:** Redis 7 (`ioredis`)
- **Secrets Management:** OpenBao (KV v2 HTTP adapter via `SecretsManagerPort`)
- **Message Broker (Phase 4):** RabbitMQ 4 (selected per ADR-0002)
- **Observability:** Pino structured logging with correlation IDs and sensitive field redaction
- **Package Management:** Native npm Workspaces with single `package-lock.json`
