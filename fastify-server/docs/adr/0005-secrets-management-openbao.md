# ADR-0005: Centralized Secrets Management with OpenBao

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

## Context

An enterprise IAM platform handles high-value credentials: OAuth 2.0 client secrets, SAML X.509 private keys, SCIM bearer tokens, and JWT signing keys. Storing these in plaintext database columns or static environment variables violates enterprise security standards.

## Decision

We integrate **OpenBao** (KV v2 Secrets Engine) as the centralized secrets manager via a Ports and Adapters abstraction (`SecretsManagerPort` in `@eip/security` and `OpenBaoClientAdapter` using OpenBao's HTTP v1 API).

- Phase 1 delivers the OpenBao Docker service, HCL server config, least-privilege IAM policy template (`infrastructure/openbao/policies/iam-service-policy.hcl`), health integration, and the `SecretsManagerPort` / `OpenBaoClientAdapter` foundation.
- Phase 2+ stores all IdP client secrets and signing keys exclusively in OpenBao from day one.

## Consequences

- No third-party proprietary Vault SDK lock-in; clean native `fetch` HTTP adapter with strict timeouts and redaction.
- Local development uses an explicit dev OpenBao container; production deployments must configure TLS and AppRole/Kubernetes auth.
