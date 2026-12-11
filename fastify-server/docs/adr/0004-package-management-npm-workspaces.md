# ADR-0004: Package Management with Native npm Workspaces

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

## Context

The backend monorepo requires workspace management across `apps/*` and `packages/*` with deterministic dependency resolution and CI/CD reproducibility.

## Decision

We use **npm** and **native npm Workspaces** exclusively, configured in `fastify-server/package.json` with a single `fastify-server/package-lock.json`.

- Internal dependencies use standard semver ranges (e.g., `"@eip/shared-kernel": "^0.1.0"`), never `workspace:*`.
- TypeScript project references (`tsconfig.json` + `tsc -b`) compile packages in topological order to `dist/` with declaration files.
- `pnpm` and `yarn` are prohibited across code, scripts, Dockerfiles, and documentation.

## Consequences

- Zero extra package manager binaries required beyond Node.js and npm.
- Reproducible installs via `npm ci` in Docker builds and CI pipelines.
