import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid, type PasswordHasherPort } from '@eip/security';
import { ConflictError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { User, type UserStatus } from '../../domain/entities/user.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { UserDto } from '../dto/identity.dto.js';
import { toUserDto } from '../services/session-issuance.service.js';

export interface CreateUserInput {
  readonly email: string;
  readonly password?: string | undefined;
  readonly displayName?: string | null | undefined;
  readonly givenName?: string | null | undefined;
  readonly familyName?: string | null | undefined;
  readonly emailVerified?: boolean | undefined;
  readonly status?: UserStatus | undefined;
  readonly profile?: Record<string, unknown> | undefined;
}

export class CreateUserUseCase {
  public constructor(
    private readonly userRepository: UserRepositoryPort,
    private readonly passwordHasher: PasswordHasherPort,
    private readonly auditRepository: AuthAuditRepositoryPort,
  ) {}

  public async execute(context: TrustedTenantContext, input: CreateUserInput): Promise<UserDto> {
    const normalizedEmail = User.normalizeEmail(input.email);
    const existing = await this.userRepository.findByEmail(context, normalizedEmail);
    if (existing) {
      throw new ConflictError(`User with email '${normalizedEmail}' already exists in this tenant`);
    }

    const passwordHash =
      input.password !== undefined ? await this.passwordHasher.hash(input.password) : null;

    const user = User.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      email: normalizedEmail,
      emailVerified: input.emailVerified ?? false,
      displayName: input.displayName,
      givenName: input.givenName,
      familyName: input.familyName,
      status: input.status ?? 'ACTIVE',
      passwordHash,
      profile: input.profile,
    });

    await this.userRepository.create(context, user);

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: AUTH_AUDIT_EVENT_TYPES.USER_CREATED,
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { userId: user.id, email: user.email, status: user.status },
    });

    return toUserDto(user);
  }
}
