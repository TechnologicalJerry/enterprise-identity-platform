import type { EphemeralStorePort, JwtTokenService } from '@eip/security';
import { UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext, type AuthenticatedUserContext } from '@eip/tenant-context';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { TenantPolicyReaderPort } from '../interfaces/tenant-policy-reader.port.js';
import { sessionCacheKey } from '../services/session-issuance.service.js';

export class ValidateSessionUseCase {
  public constructor(
    private readonly jwtTokenService: JwtTokenService,
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly userRepository: UserRepositoryPort,
    private readonly tenantPolicyReader: TenantPolicyReaderPort,
    private readonly ephemeralStore: EphemeralStorePort,
  ) {}

  public async execute(
    rawAccessToken: string,
    correlationId: string,
  ): Promise<AuthenticatedUserContext> {
    const claims = await this.jwtTokenService.verifyAccessToken(rawAccessToken);
    const context = TrustedTenantContext.createTrusted({
      tenantId: claims.tid,
      source: 'auth_token',
      correlationId,
      actorId: claims.sub,
    });

    const [session, user, policy] = await Promise.all([
      this.sessionRepository.findSessionById(context, claims.sid),
      this.userRepository.findById(context, claims.sub),
      this.tenantPolicyReader.getTenantPolicy(claims.tid),
    ]);

    if (!policy || policy.status !== 'ACTIVE') {
      throw new UnauthorizedError('Tenant is inactive');
    }

    if (!session || !session.isActive()) {
      await this.ephemeralStore.delete(sessionCacheKey(claims.sid));
      throw new UnauthorizedError('Session is invalid or revoked');
    }

    if (!user || user.status !== 'ACTIVE') {
      await this.sessionRepository.revokeSession(context, session.id, 'User account inactive');
      await this.ephemeralStore.delete(sessionCacheKey(session.id));
      throw new UnauthorizedError('User account is disabled');
    }

    return {
      userId: user.id,
      tenantId: user.tenantId,
      sessionId: session.id,
      authMethod: claims.authMethod,
      mfaVerified: claims.mfa,
      correlationId,
    };
  }
}
