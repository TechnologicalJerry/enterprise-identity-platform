import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid, type EphemeralStorePort } from '@eip/security';
import { NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { UserStatus } from '../../domain/entities/user.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { UserDto } from '../dto/identity.dto.js';
import { sessionCacheKey, toUserDto } from '../services/session-issuance.service.js';

export class TransitionUserStatusUseCase {
  public constructor(
    private readonly userRepository: UserRepositoryPort,
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly auditRepository: AuthAuditRepositoryPort,
    private readonly onUserDeactivated?: (tenantId: string, userId: string) => Promise<void>,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    userId: string,
    input: { status: UserStatus; reason?: string | undefined },
  ): Promise<UserDto> {
    const user = await this.userRepository.findById(context, userId);
    if (!user) {
      throw new NotFoundError('User', userId);
    }

    const fromStatus = user.status;
    user.transitionStatus(input.status);
    await this.userRepository.update(context, user);

    if (input.status === 'DISABLED' || input.status === 'DELETED') {
      const revokedSessionIds = await this.sessionRepository.revokeAllUserSessions(
        context,
        user.id,
        `User transitioned to ${input.status}`,
      );
      await Promise.all(
        revokedSessionIds.map((sid) => this.ephemeralStore.delete(sessionCacheKey(sid))),
      );
      if (this.onUserDeactivated) {
        await this.onUserDeactivated(context.tenantId, user.id);
      }

      if (revokedSessionIds.length > 0) {
        await this.auditRepository.record({
          id: generateUuid(),
          tenantId: context.tenantId,
          actorUserId: context.actorId ?? null,
          eventType: AUTH_AUDIT_EVENT_TYPES.SESSION_REVOKED,
          outcome: 'SUCCESS',
          correlationId: context.correlationId,
          details: {
            targetUserId: user.id,
            revokedSessionCount: revokedSessionIds.length,
            reason: input.reason ?? `User transitioned to ${input.status}`,
          },
        });
      }
    }

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: AUTH_AUDIT_EVENT_TYPES.USER_STATUS_CHANGED,
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: {
        targetUserId: user.id,
        fromStatus,
        toStatus: input.status,
        reason: input.reason ?? null,
      },
    });

    return toUserDto(user);
  }
}
