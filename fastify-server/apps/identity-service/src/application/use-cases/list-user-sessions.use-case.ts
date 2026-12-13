import type { TrustedTenantContext } from '@eip/tenant-context';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { SessionSummaryDto } from '../dto/identity.dto.js';

export class ListUserSessionsUseCase {
  public constructor(private readonly sessionRepository: SessionRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<SessionSummaryDto[]> {
    const sessions = await this.sessionRepository.listSessionsByUser(context, userId);
    return sessions.map((s) => ({
      id: s.id,
      tenantId: s.tenantId,
      userId: s.userId,
      authMethod: s.authMethod,
      providerId: s.providerId,
      mfaVerified: s.mfaVerified,
      ipAddress: s.ipAddress,
      userAgent: s.userAgent,
      expiresAt: s.expiresAt.toISOString(),
      idleExpiresAt: s.idleExpiresAt.toISOString(),
      lastActivityAt: s.lastActivityAt.toISOString(),
      revokedAt: s.revokedAt ? s.revokedAt.toISOString() : null,
      revokedReason: s.revokedReason,
      createdAt: s.createdAt.toISOString(),
    }));
  }
}
