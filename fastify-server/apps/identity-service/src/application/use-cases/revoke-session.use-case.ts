import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid, type EphemeralStorePort } from '@eip/security';
import { NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import { sessionCacheKey } from '../services/session-issuance.service.js';

export class RevokeSessionUseCase {
  public constructor(
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly auditRepository: AuthAuditRepositoryPort,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    sessionId: string,
    reason = 'Revoked by user or administrator',
  ): Promise<void> {
    const session = await this.sessionRepository.findSessionById(context, sessionId);
    if (!session) {
      throw new NotFoundError('Session', sessionId);
    }

    await this.sessionRepository.revokeSession(context, sessionId, reason);
    await this.ephemeralStore.delete(sessionCacheKey(sessionId));

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? session.userId,
      eventType: AUTH_AUDIT_EVENT_TYPES.SESSION_REVOKED,
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { sessionId, targetUserId: session.userId, reason },
    });
  }
}
