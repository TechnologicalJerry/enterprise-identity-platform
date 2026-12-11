import type { DomainEvent } from '@eip/shared-kernel';
import type { TENANT_EVENT_TYPES } from '@eip/event-contracts';

export function createTenantDomainEvent<TPayload>(params: {
  eventId: string;
  eventType: (typeof TENANT_EVENT_TYPES)[keyof typeof TENANT_EVENT_TYPES];
  aggregateId: string;
  aggregateType: 'Tenant' | 'TenantDomain';
  tenantId: string;
  correlationId?: string | undefined;
  payload: TPayload;
}): DomainEvent<TPayload> {
  return {
    eventId: params.eventId,
    eventType: params.eventType,
    eventVersion: 1,
    aggregateId: params.aggregateId,
    aggregateType: params.aggregateType,
    tenantId: params.tenantId,
    correlationId: params.correlationId,
    occurredAt: new Date(),
    payload: params.payload,
  };
}
