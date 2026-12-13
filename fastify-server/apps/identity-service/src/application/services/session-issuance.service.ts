import {
  generateSecureHexToken,
  generateUuid,
  sha256Hex,
  type EphemeralStorePort,
  type JwtTokenService,
} from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { RefreshToken } from '../../domain/entities/refresh-token.entity.js';
import { UserSession, type SessionAuthMethod } from '../../domain/entities/user-session.entity.js';
import type { User } from '../../domain/entities/user.entity.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { AuthTokenResultDto, UserDto } from '../dto/identity.dto.js';

export function toUserDto(user: User): UserDto {
  return {
    id: user.id,
    tenantId: user.tenantId,
    email: user.email,
    emailVerified: user.emailVerified,
    displayName: user.displayName,
    givenName: user.givenName,
    familyName: user.familyName,
    status: user.status,
    hasPassword: user.passwordHash !== null,
    passwordUpdatedAt: user.passwordUpdatedAt ? user.passwordUpdatedAt.toISOString() : null,
    lastLoginAt: user.lastLoginAt ? user.lastLoginAt.toISOString() : null,
    profile: user.profile,
    createdAt: user.createdAt.toISOString(),
    updatedAt: user.updatedAt.toISOString(),
  };
}

export function sessionCacheKey(sessionId: string): string {
  return `session:active:${sessionId}`;
}

export class SessionIssuanceService {
  public constructor(
    private readonly sessionRepository: SessionRepositoryPort,
    private readonly jwtTokenService: JwtTokenService,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly refreshTokenTtlDays: number,
  ) {}

  public async issueSessionAndTokens(params: {
    context: TrustedTenantContext;
    user: User;
    authMethod: SessionAuthMethod;
    providerId?: string | null | undefined;
    externalSubject?: string | null | undefined;
    mfaVerified: boolean;
    sessionTtlSeconds: number;
    idleTimeoutSeconds: number;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
  }): Promise<AuthTokenResultDto> {
    const sessionId = generateUuid();
    const tokenFamilyId = generateUuid();
    const rawRefreshToken = generateSecureHexToken(32);
    const refreshTokenHash = sha256Hex(rawRefreshToken);

    const session = UserSession.create({
      id: sessionId,
      tenantId: params.user.tenantId,
      userId: params.user.id,
      authMethod: params.authMethod,
      providerId: params.providerId,
      externalSubject: params.externalSubject,
      mfaVerified: params.mfaVerified,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      sessionTtlSeconds: params.sessionTtlSeconds,
      idleTimeoutSeconds: params.idleTimeoutSeconds,
    });

    const refreshToken = RefreshToken.create({
      id: generateUuid(),
      tenantId: params.user.tenantId,
      sessionId: session.id,
      userId: params.user.id,
      tokenFamilyId,
      tokenHash: refreshTokenHash,
      ttlDays: this.refreshTokenTtlDays,
    });

    await this.sessionRepository.createSessionWithRefreshToken(
      params.context,
      session,
      refreshToken,
    );

    await this.ephemeralStore.set(
      sessionCacheKey(session.id),
      JSON.stringify({ tenantId: params.user.tenantId, userId: params.user.id }),
      params.sessionTtlSeconds,
    );

    const access = await this.jwtTokenService.signAccessToken({
      sub: params.user.id,
      tid: params.user.tenantId,
      sid: session.id,
      authMethod: params.authMethod,
      mfa: params.mfaVerified,
    });

    return {
      accessToken: access.token,
      refreshToken: rawRefreshToken,
      tokenType: 'Bearer',
      expiresInSeconds: access.expiresInSeconds,
      sessionId: session.id,
      user: toUserDto(params.user),
    };
  }
}
