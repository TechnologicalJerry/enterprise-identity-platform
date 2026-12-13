import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid, type PasswordHasherPort } from '@eip/security';
import { ForbiddenError, UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import { User } from '../../domain/entities/user.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { AuthTokenResultDto } from '../dto/identity.dto.js';
import type { TenantPolicyReaderPort } from '../interfaces/tenant-policy-reader.port.js';
import type { SessionIssuanceService } from '../services/session-issuance.service.js';

export interface LocalLoginInput {
  readonly tenantId?: string | undefined;
  readonly tenantSlug?: string | undefined;
  readonly email: string;
  readonly password: string;
  readonly correlationId: string;
  readonly ipAddress?: string | null | undefined;
  readonly userAgent?: string | null | undefined;
}

// Precomputed Argon2id dummy hash used to keep failed login timing uniform when user is absent
const DUMMY_ARGON2ID_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export class LocalLoginUseCase {
  public constructor(
    private readonly tenantPolicyReader: TenantPolicyReaderPort,
    private readonly userRepository: UserRepositoryPort,
    private readonly passwordHasher: PasswordHasherPort,
    private readonly sessionIssuance: SessionIssuanceService,
    private readonly auditRepository: AuthAuditRepositoryPort,
  ) {}

  public async execute(input: LocalLoginInput): Promise<AuthTokenResultDto> {
    const policy = input.tenantId
      ? await this.tenantPolicyReader.getTenantPolicy(input.tenantId)
      : input.tenantSlug
        ? await this.tenantPolicyReader.getTenantPolicyBySlug(input.tenantSlug.trim().toLowerCase())
        : null;

    if (!policy || policy.status !== 'ACTIVE') {
      throw new UnauthorizedError('Invalid credentials or inactive tenant');
    }

    if (
      !policy.allowLocalAuth ||
      policy.enforceSso ||
      !policy.allowedAuthMethods.includes('LOCAL')
    ) {
      await this.auditRepository.record({
        id: generateUuid(),
        tenantId: policy.tenantId,
        eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_LOCAL_FAILURE,
        outcome: 'FAILURE',
        correlationId: input.correlationId,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: { reason: 'local_auth_disabled_by_policy' },
      });
      throw new ForbiddenError('Local password authentication is disabled for this tenant');
    }

    const context = TrustedTenantContext.createTrusted({
      tenantId: policy.tenantId,
      source: 'auth_token',
      correlationId: input.correlationId,
    });

    const normalizedEmail = User.normalizeEmail(input.email);
    const user = await this.userRepository.findByEmail(context, normalizedEmail);

    if (!user || !user.passwordHash) {
      await this.passwordHasher.verify(DUMMY_ARGON2ID_HASH, input.password);
      await this.auditRepository.record({
        id: generateUuid(),
        tenantId: policy.tenantId,
        eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_LOCAL_FAILURE,
        outcome: 'FAILURE',
        correlationId: input.correlationId,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: { reason: 'invalid_credentials' },
      });
      throw new UnauthorizedError('Invalid email or password');
    }

    const passwordValid = await this.passwordHasher.verify(user.passwordHash, input.password);
    if (!passwordValid) {
      await this.auditRepository.record({
        id: generateUuid(),
        tenantId: policy.tenantId,
        actorUserId: user.id,
        eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_LOCAL_FAILURE,
        outcome: 'FAILURE',
        correlationId: input.correlationId,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: { reason: 'invalid_password' },
      });
      throw new UnauthorizedError('Invalid email or password');
    }

    if (user.status !== 'ACTIVE') {
      await this.auditRepository.record({
        id: generateUuid(),
        tenantId: policy.tenantId,
        actorUserId: user.id,
        eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_LOCAL_FAILURE,
        outcome: 'FAILURE',
        correlationId: input.correlationId,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: { reason: `user_status_${user.status.toLowerCase()}` },
      });
      user.assertCanAuthenticate();
    }

    user.recordLogin();
    await this.userRepository.update(context, user);

    const authResult = await this.sessionIssuance.issueSessionAndTokens({
      context,
      user,
      authMethod: 'LOCAL',
      mfaVerified: false,
      sessionTtlSeconds: policy.sessionTtlSeconds,
      idleTimeoutSeconds: policy.idleTimeoutSeconds,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: policy.tenantId,
      actorUserId: user.id,
      eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_LOCAL_SUCCESS,
      outcome: 'SUCCESS',
      correlationId: input.correlationId,
      ipAddress: input.ipAddress ?? null,
      userAgent: input.userAgent ?? null,
      details: { sessionId: authResult.sessionId },
    });

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: policy.tenantId,
      actorUserId: user.id,
      eventType: AUTH_AUDIT_EVENT_TYPES.SESSION_CREATED,
      outcome: 'SUCCESS',
      correlationId: input.correlationId,
      ipAddress: input.ipAddress ?? null,
      userAgent: input.userAgent ?? null,
      details: { sessionId: authResult.sessionId, authMethod: 'LOCAL' },
    });

    return authResult;
  }
}
