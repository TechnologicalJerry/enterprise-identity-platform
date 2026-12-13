import type { UserStatus } from '../../domain/entities/user.entity.js';
import type { SessionAuthMethod } from '../../domain/entities/user-session.entity.js';

export interface UserDto {
  readonly id: string;
  readonly tenantId: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName: string | null;
  readonly givenName: string | null;
  readonly familyName: string | null;
  readonly status: UserStatus;
  readonly hasPassword: boolean;
  readonly passwordUpdatedAt: string | null;
  readonly lastLoginAt: string | null;
  readonly profile: Record<string, unknown>;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface ExternalIdentityDto {
  readonly id: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly providerId: string;
  readonly providerSubject: string;
  readonly email: string | null;
  readonly attributes: Record<string, unknown>;
  readonly lastAuthenticatedAt: string | null;
  readonly createdAt: string;
}

export interface SessionSummaryDto {
  readonly id: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly authMethod: SessionAuthMethod;
  readonly providerId: string | null;
  readonly mfaVerified: boolean;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly expiresAt: string;
  readonly idleExpiresAt: string;
  readonly lastActivityAt: string;
  readonly revokedAt: string | null;
  readonly revokedReason: string | null;
  readonly createdAt: string;
}

export interface AuthTokenResultDto {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly tokenType: 'Bearer';
  readonly expiresInSeconds: number;
  readonly sessionId: string;
  readonly user: UserDto;
}

export interface AuthAuditEventDto {
  readonly id: string;
  readonly tenantId: string | null;
  readonly actorUserId: string | null;
  readonly eventType: string;
  readonly outcome: 'SUCCESS' | 'FAILURE';
  readonly correlationId: string | null;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly details: Record<string, unknown>;
  readonly occurredAt: string;
}
