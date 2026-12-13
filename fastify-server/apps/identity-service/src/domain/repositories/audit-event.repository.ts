import type { AuthAuditEventType } from '@eip/event-contracts';
import type { TrustedTenantContext } from '@eip/tenant-context';

export interface AuthAuditRecord {
  readonly id: string;
  readonly tenantId?: string | null | undefined;
  readonly actorUserId?: string | null | undefined;
  readonly eventType: AuthAuditEventType;
  readonly outcome: 'SUCCESS' | 'FAILURE';
  readonly correlationId?: string | null | undefined;
  readonly ipAddress?: string | null | undefined;
  readonly userAgent?: string | null | undefined;
  readonly details?: Record<string, unknown> | undefined;
  readonly occurredAt?: Date | undefined;
}

export interface AuthAuditRepositoryPort {
  record(event: AuthAuditRecord): Promise<void>;
  listByTenant(
    context: TrustedTenantContext,
    filter: { page: number; pageSize: number; eventType?: string | undefined },
  ): Promise<{ items: AuthAuditRecord[]; totalItems: number }>;
}
