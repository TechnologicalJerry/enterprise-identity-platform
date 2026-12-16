# Enterprise Identity Platform — Backend (`fastify-server`)

Multi-tenant Enterprise Identity and Access Management (IAM) backend built with Node.js, Fastify v5, TypeScript (strict), Drizzle ORM, PostgreSQL Row-Level Security (RLS), Redis, OpenBao, and RabbitMQ, managed exclusively with native **npm Workspaces**.

## Prerequisites

- Node.js `>=22.0.0` and npm `>=10.0.0`
- Docker & Docker Compose (for local PostgreSQL 17, Redis 7, OpenBao, RabbitMQ)

## Quick Start

```bash
cd fastify-server
cp .env.example .env
docker compose up -d
npm ci
npm run build
npm run db:migrate
npm run dev:gateway
```

- API Gateway: `http://localhost:4000`
- Swagger UI: `http://localhost:4000/docs`
- Health / Readiness: `http://localhost:4000/health`, `http://localhost:4000/ready`

## Workspace Commands

- `npm run build` — Compile all workspace packages and apps (`tsc -b`)
- `npm run typecheck` — Type-check across all workspaces
- `npm run lint` — Run ESLint across the monorepo
- `npm run format:check` — Check Prettier formatting
- `npm test` — Run Vitest test suite
- `npm run db:migrate` — Apply SQL migrations using `DATABASE_MIGRATION_URL` (or `DATABASE_URL`)
- `npm run dev:gateway` — Run API Gateway in watch mode
- `npm run dev:tenant` — Run Tenant Service standalone in watch mode

## Documentation

- [Architecture Overview](./docs/architecture/overview.md)
- [Service Boundaries](./docs/architecture/service-boundaries.md)
- [Development Roadmap](./docs/architecture/development-roadmap.md)
- [Implementation Progress](./docs/implementation-progress.md)
- [Security Model](./docs/security/security-model.md)
- [Multi-Tenant PostgreSQL RLS](./docs/database/multi-tenant-rls.md)
- [Phase 1 API Reference](./docs/api/phase-1-api.md)
- [ADRs](./docs/adr/)
