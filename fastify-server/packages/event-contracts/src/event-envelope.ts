export interface IntegrationEventEnvelope<TPayload = Record<string, unknown>> {
  readonly eventId: string;
  readonly eventType: string;
  readonly eventVersion: number;
  readonly occurredAt: string;
  readonly producer: string;
  readonly correlationId: string;
  readonly tenantId?: string | undefined;
  readonly payload: TPayload;
}
