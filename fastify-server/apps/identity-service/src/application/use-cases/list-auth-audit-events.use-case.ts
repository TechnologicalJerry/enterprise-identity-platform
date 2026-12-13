import type { PaginationMeta } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { AuthAuditEventDto } from '../dto/identity.dto.js';

export class ListAuthAuditEventsUseCase {
  public constructor(private readonly auditRepository: AuthAuditRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    filter: { page: number; pageSize: number; eventType?: string | undefined },
  ): Promise<{ items: AuthAuditEventDto[]; pagination: PaginationMeta }> {
    const { items, totalItems } = await this.auditRepository.listByTenant(context, filter);
    return {
      items: items.map((e) => ({
        id: e.id,
        tenantId: e.tenantId ?? null,
        actorUserId: e.actorUserId ?? null,
        eventType: e.eventType,
        outcome: e.outcome,
        correlationId: e.correlationId ?? null,
        ipAddress: e.ipAddress ?? null,
        userAgent: e.userAgent ?? null,
        details: e.details ?? {},
        occurredAt: (e.occurredAt ?? new Date()).toISOString(),
      })),
      pagination: {
        page: filter.page,
        pageSize: filter.pageSize,
        totalItems,
        totalPages: Math.max(1, Math.ceil(totalItems / filter.pageSize)),
      },
    };
  }
}
