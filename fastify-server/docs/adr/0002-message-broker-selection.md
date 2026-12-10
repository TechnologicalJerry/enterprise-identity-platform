# ADR-0002: Message Broker Selection (RabbitMQ vs. Apache Kafka)

- **Status:** Accepted
- **Date:** 2026-12-08
- **Phase:** Phase 1 — Backend Foundation, Architecture & Multi-Tenancy

## Context

The platform requires an asynchronous message broker (activated operationally in Phase 4) to support:

- Transactional Outbox Pattern publishing from domain/application transactions.
- Routing domain and integration events (authentication audit events, SCIM provisioning, user lifecycle deactivation, notifications).
- Per-message acknowledgment, exponential retry queues, and Dead-Letter Queues (DLQ).
- Idempotent event consumers with distributed correlation IDs.

We evaluated **RabbitMQ** and **Apache Kafka**.

## Decision

We selected **RabbitMQ** (AMQP 0-9-1) as the platform message broker.

## Rationale

- **Routing & Work-Queue Semantics:** IAM workflows (audit logging, email verification notifications, SCIM provisioning reconciliation, session revocation fan-out) map naturally to AMQP topic exchanges (`eip.events`) with routing keys (`tenant.domain.verified`, `identity.user.deactivated`, `audit.auth.failed`).
- **Native DLX & Retry Support:** RabbitMQ provides native per-message `ack`/`nack`, Dead-Letter Exchanges (DLX), and TTL-based delayed retry queues without custom offset-tracking infrastructure.
- **Operational Simplicity:** RabbitMQ runs reliably as a lightweight single container in local development and modest cluster topologies in production, avoiding the JVM/KRaft/Schema-Registry operational overhead of Kafka when high-throughput stream replay is not a primary requirement.

## Consequences

- Phase 1 defines typed event contracts in `@eip/event-contracts` and includes RabbitMQ in `docker-compose.yml` for infrastructure readiness.
- Phase 4 will implement the Transactional Outbox table, outbox relay worker, AMQP adapter (`amqplib`), retry topology, and idempotent consumers.
