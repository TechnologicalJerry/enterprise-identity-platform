export interface DomainEvent<TPayload = Record<string, unknown>> {
  readonly eventId: string;
  readonly eventType: string;
  readonly eventVersion: number;
  readonly aggregateId: string;
  readonly aggregateType: string;
  readonly tenantId?: string | undefined;
  readonly correlationId?: string | undefined;
  readonly occurredAt: Date;
  readonly payload: TPayload;
}
