import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid } from '@eip/security';
import { ConflictError, NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { ExternalIdentity } from '../../domain/entities/external-identity.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { ExternalIdentityDto } from '../dto/identity.dto.js';

export class LinkExternalIdentityUseCase {
  public constructor(
    private readonly userRepository: UserRepositoryPort,
    private readonly auditRepository: AuthAuditRepositoryPort,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    userId: string,
    input: {
      providerId: string;
      providerSubject: string;
      email?: string | null | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<ExternalIdentityDto> {
    const user = await this.userRepository.findById(context, userId);
    if (!user) {
      throw new NotFoundError('User', userId);
    }

    const existing = await this.userRepository.findExternalIdentityBySubject(
      context,
      input.providerId,
      input.providerSubject,
    );
    if (existing) {
      throw new ConflictError(
        `External identity '${input.providerSubject}' for provider '${input.providerId}' is already linked`,
      );
    }

    const identity = ExternalIdentity.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      userId: user.id,
      providerId: input.providerId,
      providerSubject: input.providerSubject,
      email: input.email ?? user.email,
      attributes: input.attributes,
    });

    await this.userRepository.createExternalIdentity(context, identity);

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? user.id,
      eventType: AUTH_AUDIT_EVENT_TYPES.USER_LINKED,
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: {
        userId: user.id,
        providerId: input.providerId,
        providerSubject: input.providerSubject,
      },
    });

    return {
      id: identity.id,
      tenantId: identity.tenantId,
      userId: identity.userId,
      providerId: identity.providerId,
      providerSubject: identity.providerSubject,
      email: identity.email,
      attributes: identity.attributes,
      lastAuthenticatedAt: identity.lastAuthenticatedAt
        ? identity.lastAuthenticatedAt.toISOString()
        : null,
      createdAt: identity.createdAt.toISOString(),
    };
  }
}
