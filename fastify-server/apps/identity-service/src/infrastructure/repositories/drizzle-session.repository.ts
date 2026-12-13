import { and, desc, eq, isNull } from 'drizzle-orm';
import {
  refreshTokens as refreshTokensTable,
  userSessions as userSessionsTable,
  type RefreshTokenRow,
  type TenantDatabaseContext,
  type UserSessionRow,
} from '@eip/database';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { RefreshToken } from '../../domain/entities/refresh-token.entity.js';
import { UserSession, type SessionAuthMethod } from '../../domain/entities/user-session.entity.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';

function mapSessionRow(row: UserSessionRow): UserSession {
  return UserSession.rehydrate(row.id, {
    tenantId: row.tenantId,
    userId: row.userId,
    authMethod: row.authMethod as SessionAuthMethod,
    providerId: row.providerId,
    externalSubject: row.externalSubject,
    mfaVerified: row.mfaVerified,
    ipAddress: row.ipAddress,
    userAgent: row.userAgent,
    expiresAt: row.expiresAt,
    idleExpiresAt: row.idleExpiresAt,
    lastActivityAt: row.lastActivityAt,
    revokedAt: row.revokedAt,
    revokedReason: row.revokedReason,
    createdAt: row.createdAt,
  });
}

function mapRefreshTokenRow(row: RefreshTokenRow): RefreshToken {
  return RefreshToken.rehydrate(row.id, {
    tenantId: row.tenantId,
    sessionId: row.sessionId,
    userId: row.userId,
    tokenFamilyId: row.tokenFamilyId,
    tokenHash: row.tokenHash,
    expiresAt: row.expiresAt,
    usedAt: row.usedAt,
    revokedAt: row.revokedAt,
    replacedByTokenId: row.replacedByTokenId,
    createdAt: row.createdAt,
  });
}

export class DrizzleSessionRepository implements SessionRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async createSessionWithRefreshToken(
    context: TrustedTenantContext,
    session: UserSession,
    refreshToken: RefreshToken,
  ): Promise<void> {
    context.assertMatchesTenant(session.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(userSessionsTable).values({
        id: session.id,
        tenantId: session.tenantId,
        userId: session.userId,
        authMethod: session.authMethod,
        providerId: session.providerId,
        externalSubject: session.externalSubject,
        mfaVerified: session.mfaVerified,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        expiresAt: session.expiresAt,
        idleExpiresAt: session.idleExpiresAt,
        lastActivityAt: session.lastActivityAt,
        revokedAt: session.revokedAt,
        revokedReason: session.revokedReason,
        createdAt: session.createdAt,
      });

      await tx.insert(refreshTokensTable).values({
        id: refreshToken.id,
        tenantId: refreshToken.tenantId,
        sessionId: refreshToken.sessionId,
        userId: refreshToken.userId,
        tokenFamilyId: refreshToken.tokenFamilyId,
        tokenHash: refreshToken.tokenHash,
        expiresAt: refreshToken.expiresAt,
        usedAt: refreshToken.usedAt,
        revokedAt: refreshToken.revokedAt,
        replacedByTokenId: refreshToken.replacedByTokenId,
        createdAt: refreshToken.createdAt,
      });
    });
  }

  public async findSessionById(
    context: TrustedTenantContext,
    sessionId: string,
  ): Promise<UserSession | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(userSessionsTable)
        .where(
          and(
            eq(userSessionsTable.id, sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapSessionRow(row) : null;
    });
  }

  public async findSessionByIdLookup(sessionId: string): Promise<UserSession | null> {
    return this.dbContext.withSessionLookupScope(async (tx) => {
      const rows = await tx
        .select()
        .from(userSessionsTable)
        .where(eq(userSessionsTable.id, sessionId))
        .limit(1);
      const row = rows[0];
      return row ? mapSessionRow(row) : null;
    });
  }

  public async listSessionsByUser(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<UserSession[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(userSessionsTable)
        .where(
          and(
            eq(userSessionsTable.tenantId, context.tenantId),
            eq(userSessionsTable.userId, userId),
          ),
        )
        .orderBy(desc(userSessionsTable.createdAt));
      return rows.map(mapSessionRow);
    });
  }

  public async touchSession(
    context: TrustedTenantContext,
    sessionId: string,
    idleTimeoutSeconds: number,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(userSessionsTable)
        .where(
          and(
            eq(userSessionsTable.id, sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      if (!row) return;
      const now = new Date();
      const idleExpiresAt = new Date(
        Math.min(row.expiresAt.getTime(), now.getTime() + idleTimeoutSeconds * 1000),
      );
      await tx
        .update(userSessionsTable)
        .set({ lastActivityAt: now, idleExpiresAt })
        .where(
          and(
            eq(userSessionsTable.id, sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
          ),
        );
    });
  }

  public async revokeSession(
    context: TrustedTenantContext,
    sessionId: string,
    reason: string,
  ): Promise<void> {
    const now = new Date();
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(userSessionsTable)
        .set({ revokedAt: now, revokedReason: reason })
        .where(
          and(
            eq(userSessionsTable.id, sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
            isNull(userSessionsTable.revokedAt),
          ),
        );

      await tx
        .update(refreshTokensTable)
        .set({ revokedAt: now })
        .where(
          and(
            eq(refreshTokensTable.sessionId, sessionId),
            eq(refreshTokensTable.tenantId, context.tenantId),
            isNull(refreshTokensTable.revokedAt),
          ),
        );
    });
  }

  public async revokeAllUserSessions(
    context: TrustedTenantContext,
    userId: string,
    reason: string,
  ): Promise<string[]> {
    const now = new Date();
    return this.dbContext.withTenant(context, async (tx) => {
      const revoked = await tx
        .update(userSessionsTable)
        .set({ revokedAt: now, revokedReason: reason })
        .where(
          and(
            eq(userSessionsTable.tenantId, context.tenantId),
            eq(userSessionsTable.userId, userId),
            isNull(userSessionsTable.revokedAt),
          ),
        )
        .returning({ id: userSessionsTable.id });

      await tx
        .update(refreshTokensTable)
        .set({ revokedAt: now })
        .where(
          and(
            eq(refreshTokensTable.tenantId, context.tenantId),
            eq(refreshTokensTable.userId, userId),
            isNull(refreshTokensTable.revokedAt),
          ),
        );

      return revoked.map((r) => r.id);
    });
  }

  public async findRefreshTokenByHashLookup(tokenHash: string): Promise<RefreshToken | null> {
    return this.dbContext.withSessionLookupScope(async (tx) => {
      const rows = await tx
        .select()
        .from(refreshTokensTable)
        .where(eq(refreshTokensTable.tokenHash, tokenHash))
        .limit(1);
      const row = rows[0];
      return row ? mapRefreshTokenRow(row) : null;
    });
  }

  public async rotateRefreshToken(
    context: TrustedTenantContext,
    oldTokenId: string,
    newToken: RefreshToken,
    idleTimeoutSeconds: number,
  ): Promise<void> {
    context.assertMatchesTenant(newToken.tenantId);
    const now = new Date();
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(refreshTokensTable)
        .set({
          usedAt: now,
          replacedByTokenId: newToken.id,
        })
        .where(
          and(
            eq(refreshTokensTable.id, oldTokenId),
            eq(refreshTokensTable.tenantId, context.tenantId),
          ),
        );

      await tx.insert(refreshTokensTable).values({
        id: newToken.id,
        tenantId: newToken.tenantId,
        sessionId: newToken.sessionId,
        userId: newToken.userId,
        tokenFamilyId: newToken.tokenFamilyId,
        tokenHash: newToken.tokenHash,
        expiresAt: newToken.expiresAt,
        usedAt: null,
        revokedAt: null,
        replacedByTokenId: null,
        createdAt: newToken.createdAt,
      });

      const sessionRows = await tx
        .select({ expiresAt: userSessionsTable.expiresAt })
        .from(userSessionsTable)
        .where(
          and(
            eq(userSessionsTable.id, newToken.sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);

      const sessionRow = sessionRows[0];
      if (sessionRow) {
        const idleExpiresAt = new Date(
          Math.min(sessionRow.expiresAt.getTime(), now.getTime() + idleTimeoutSeconds * 1000),
        );
        await tx
          .update(userSessionsTable)
          .set({ lastActivityAt: now, idleExpiresAt })
          .where(
            and(
              eq(userSessionsTable.id, newToken.sessionId),
              eq(userSessionsTable.tenantId, context.tenantId),
            ),
          );
      }
    });
  }

  public async revokeRefreshTokenFamily(
    context: TrustedTenantContext,
    tokenFamilyId: string,
    sessionId: string,
    reason: string,
  ): Promise<void> {
    const now = new Date();
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(refreshTokensTable)
        .set({ revokedAt: now })
        .where(
          and(
            eq(refreshTokensTable.tenantId, context.tenantId),
            eq(refreshTokensTable.tokenFamilyId, tokenFamilyId),
            isNull(refreshTokensTable.revokedAt),
          ),
        );

      await tx
        .update(userSessionsTable)
        .set({ revokedAt: now, revokedReason: reason })
        .where(
          and(
            eq(userSessionsTable.id, sessionId),
            eq(userSessionsTable.tenantId, context.tenantId),
            isNull(userSessionsTable.revokedAt),
          ),
        );
    });
  }
}
