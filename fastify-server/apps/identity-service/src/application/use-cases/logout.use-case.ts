import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid, type EphemeralStorePort } from '@eip/security';
import type { AuthenticatedUserContext } from '@eip/tenant-context';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import { sessionCacheKey } from '../services/session-issuance.service.js';

export class LogoutUseCase {
  public constructor(
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly auditRepository: AuthAuditRepositoryPort,
  ) {}

  public async execute(
    authContext: AuthenticatedUserContext,
    reason = 'User logout',
  ): Promise<void> {
    const tenantContext = TrustedTenantContext.createTrusted({
      tenantId: authContext.tenantId,
      source: 'auth_token',
      correlationId: authContext.correlationId,
      actorId: authContext.userId,
    });

    await this.sessionRepository.revokeSession(tenantContext, authContext.sessionId, reason);
    await this.ephemeralStore.delete(sessionCacheKey(authContext.sessionId));

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: authContext.tenantId,
      actorUserId: authContext.userId,
      eventType: AUTH_AUDIT_EVENT_TYPES.SESSION_REVOKED,
      outcome: 'SUCCESS',
      correlationId: authContext.correlationId,
      details: { sessionId: authContext.sessionId, reason },
    });
  }
}
