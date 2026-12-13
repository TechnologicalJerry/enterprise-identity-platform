import { and, count, desc, eq } from 'drizzle-orm';
import { authAuditEvents as auditTable, type TenantDatabaseContext } from '@eip/database';
import { TrustedTenantContext } from '@eip/tenant-context';
import type {
  AuthAuditRecord,
  AuthAuditRepositoryPort,
} from '../../domain/repositories/audit-event.repository.js';

export class DrizzleAuthAuditRepository implements AuthAuditRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async record(event: AuthAuditRecord): Promise<void> {
    const insertValues = {
      id: event.id,
      tenantId: event.tenantId ?? null,
      actorUserId: event.actorUserId ?? null,
      eventType: event.eventType,
      outcome: event.outcome,
      correlationId: event.correlationId ?? null,
      ipAddress: event.ipAddress ?? null,
      userAgent: event.userAgent ?? null,
      details: event.details ?? {},
      occurredAt: event.occurredAt ?? new Date(),
    };

    if (event.tenantId) {
      const ctx = TrustedTenantContext.createTrusted({
        tenantId: event.tenantId,
        source: 'auth_token',
        correlationId: event.correlationId ?? event.id,
      });
      await this.dbContext.withTenant(ctx, async (tx) => {
        await tx.insert(auditTable).values(insertValues);
      });
      return;
    }

    await this.dbContext.withPlatformScope(async (tx) => {
      await tx.insert(auditTable).values(insertValues);
    });
  }

  public async listByTenant(
    context: TrustedTenantContext,
    filter: { page: number; pageSize: number; eventType?: string | undefined },
  ): Promise<{ items: AuthAuditRecord[]; totalItems: number }> {
    return this.dbContext.withTenant(context, async (tx) => {
      const condition = filter.eventType
        ? and(eq(auditTable.tenantId, context.tenantId), eq(auditTable.eventType, filter.eventType))
        : eq(auditTable.tenantId, context.tenantId);
      const offset = (filter.page - 1) * filter.pageSize;

      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(auditTable).where(condition),
        tx
          .select()
          .from(auditTable)
          .where(condition)
          .orderBy(desc(auditTable.occurredAt))
          .limit(filter.pageSize)
          .offset(offset),
      ]);

      return {
        items: rows.map((row) => ({
          id: row.id,
          tenantId: row.tenantId,
          actorUserId: row.actorUserId,
          eventType: row.eventType as AuthAuditRecord['eventType'],
          outcome: row.outcome as 'SUCCESS' | 'FAILURE',
          correlationId: row.correlationId,
          ipAddress: row.ipAddress,
          userAgent: row.userAgent,
          details: row.details,
          occurredAt: row.occurredAt,
        })),
        totalItems: countRows[0]?.value ?? 0,
      };
    });
  }
}
