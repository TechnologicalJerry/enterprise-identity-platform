import type { AuthAuditEventType } from '@eip/event-contracts';

export interface AuthzAuditEventInput {
  readonly tenantId?: string | null | undefined;
  readonly actorUserId?: string | null | undefined;
  readonly eventType: AuthAuditEventType;
  readonly outcome: 'SUCCESS' | 'FAILURE';
  readonly correlationId: string;
  readonly details?: Record<string, unknown> | undefined;
}

export interface AuthzAuditWriterPort {
  record(event: AuthzAuditEventInput): Promise<void>;
}
