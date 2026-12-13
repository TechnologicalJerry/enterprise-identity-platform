import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import {
  generateSecureHexToken,
  generateUuid,
  sha256Hex,
  type EphemeralStorePort,
  type JwtTokenService,
} from '@eip/security';
import { UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import { RefreshToken } from '../../domain/entities/refresh-token.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { AuthTokenResultDto } from '../dto/identity.dto.js';
import type { TenantPolicyReaderPort } from '../interfaces/tenant-policy-reader.port.js';
import { sessionCacheKey, toUserDto } from '../services/session-issuance.service.js';

export class RefreshTokenUseCase {
  public constructor(
    private readonly tenantPolicyReader: TenantPolicyReaderPort,
    private readonly userRepository: UserRepositoryPort,
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly jwtTokenService: JwtTokenService,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly auditRepository: AuthAuditRepositoryPort,
    private readonly refreshTokenTtlDays: number,
  ) {}

  public async execute(params: {
    refreshToken: string;
    correlationId: string;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
  }): Promise<AuthTokenResultDto> {
    const tokenHash = sha256Hex(params.refreshToken);
    const existingToken = await this.sessionRepository.findRefreshTokenByHashLookup(tokenHash);
    if (!existingToken) {
      throw new UnauthorizedError('Invalid refresh token');
    }

    const context = TrustedTenantContext.createTrusted({
      tenantId: existingToken.tenantId,
      source: 'auth_token',
      correlationId: params.correlationId,
      actorId: existingToken.userId,
    });

    // Refresh token reuse detection: revoke entire token family and parent session
    if (existingToken.isReused()) {
      await this.sessionRepository.revokeRefreshTokenFamily(
        context,
        existingToken.tokenFamilyId,
        existingToken.sessionId,
        'Refresh token reuse detected',
      );
      await this.ephemeralStore.delete(sessionCacheKey(existingToken.sessionId));

      await this.auditRepository.record({
        id: generateUuid(),
        tenantId: existingToken.tenantId,
        actorUserId: existingToken.userId,
        eventType: AUTH_AUDIT_EVENT_TYPES.TOKEN_REFRESH_REUSE_DETECTED,
        outcome: 'FAILURE',
        correlationId: params.correlationId,
        ipAddress: params.ipAddress ?? null,
        userAgent: params.userAgent ?? null,
        details: {
          sessionId: existingToken.sessionId,
          tokenFamilyId: existingToken.tokenFamilyId,
        },
      });
      throw new UnauthorizedError('Refresh token reuse detected; session revoked');
    }

    if (!existingToken.isValid()) {
      throw new UnauthorizedError('Refresh token expired or revoked');
    }

    const [session, user, policy] = await Promise.all([
      this.sessionRepository.findSessionById(context, existingToken.sessionId),
      this.userRepository.findById(context, existingToken.userId),
      this.tenantPolicyReader.getTenantPolicy(existingToken.tenantId),
    ]);

    if (!policy || policy.status !== 'ACTIVE') {
      throw new UnauthorizedError('Tenant is inactive');
    }

    if (!session || !session.isActive()) {
      throw new UnauthorizedError('Session has expired or been revoked');
    }

    if (!user || user.status !== 'ACTIVE') {
      await this.sessionRepository.revokeSession(context, session.id, 'User account inactive');
      await this.ephemeralStore.delete(sessionCacheKey(session.id));
      throw new UnauthorizedError('User account is inactive');
    }

    const newRawRefreshToken = generateSecureHexToken(32);
    const newToken = RefreshToken.create({
      id: generateUuid(),
      tenantId: existingToken.tenantId,
      sessionId: session.id,
      userId: user.id,
      tokenFamilyId: existingToken.tokenFamilyId,
      tokenHash: sha256Hex(newRawRefreshToken),
      ttlDays: this.refreshTokenTtlDays,
    });

    await this.sessionRepository.rotateRefreshToken(
      context,
      existingToken.id,
      newToken,
      policy.idleTimeoutSeconds,
    );

    const access = await this.jwtTokenService.signAccessToken({
      sub: user.id,
      tid: user.tenantId,
      sid: session.id,
      authMethod: session.authMethod,
      mfa: session.mfaVerified,
    });

    return {
      accessToken: access.token,
      refreshToken: newRawRefreshToken,
      tokenType: 'Bearer',
      expiresInSeconds: access.expiresInSeconds,
      sessionId: session.id,
      user: toUserDto(user),
    };
  }
}
