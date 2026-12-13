import type { TrustedTenantContext } from '@eip/tenant-context';
import type { RefreshToken } from '../entities/refresh-token.entity.js';
import type { UserSession } from '../entities/user-session.entity.js';

export interface SessionRepositoryPort {
  createSessionWithRefreshToken(
    context: TrustedTenantContext,
    session: UserSession,
    refreshToken: RefreshToken,
  ): Promise<void>;
  findSessionById(context: TrustedTenantContext, sessionId: string): Promise<UserSession | null>;
  findSessionByIdLookup(sessionId: string): Promise<UserSession | null>;
  listSessionsByUser(context: TrustedTenantContext, userId: string): Promise<UserSession[]>;
  touchSession(
    context: TrustedTenantContext,
    sessionId: string,
    idleTimeoutSeconds: number,
  ): Promise<void>;
  revokeSession(context: TrustedTenantContext, sessionId: string, reason: string): Promise<void>;
  revokeAllUserSessions(
    context: TrustedTenantContext,
    userId: string,
    reason: string,
  ): Promise<string[]>;

  findRefreshTokenByHashLookup(tokenHash: string): Promise<RefreshToken | null>;
  rotateRefreshToken(
    context: TrustedTenantContext,
    oldTokenId: string,
    newToken: RefreshToken,
    idleTimeoutSeconds: number,
  ): Promise<void>;
  revokeRefreshTokenFamily(
    context: TrustedTenantContext,
    tokenFamilyId: string,
    sessionId: string,
    reason: string,
  ): Promise<void>;
}
