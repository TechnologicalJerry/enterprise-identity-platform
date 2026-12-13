import {
  Argon2PasswordHasher,
  InMemoryEphemeralStore,
  JwtTokenService,
  sha256Hex,
} from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { describe, expect, it } from 'vitest';
import type { ExternalIdentity } from '../../domain/entities/external-identity.entity.js';
import type { RefreshToken } from '../../domain/entities/refresh-token.entity.js';
import type { UserSession } from '../../domain/entities/user-session.entity.js';
import type { User } from '../../domain/entities/user.entity.js';
import type {
  AuthAuditRecord,
  AuthAuditRepositoryPort,
} from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type {
  ListUsersFilter,
  PaginatedUsers,
  UserRepositoryPort,
} from '../../domain/repositories/user.repository.js';
import type {
  TenantPolicyReaderPort,
  TenantPolicySnapshot,
} from '../interfaces/tenant-policy-reader.port.js';
import { SessionIssuanceService } from '../services/session-issuance.service.js';
import { CompleteFederatedLoginUseCase } from '../use-cases/complete-federated-login.use-case.js';
import { CreateUserUseCase } from '../use-cases/create-user.use-case.js';
import { LocalLoginUseCase } from '../use-cases/local-login.use-case.js';
import { RefreshTokenUseCase } from '../use-cases/refresh-token.use-case.js';
import { TransitionUserStatusUseCase } from '../use-cases/transition-user-status.use-case.js';

class InMemoryUserRepo implements UserRepositoryPort {
  public readonly users = new Map<string, User>();
  public readonly externals = new Map<string, ExternalIdentity>();

  public async create(_ctx: TrustedTenantContext, user: User): Promise<void> {
    this.users.set(user.id, user);
  }
  public async findById(ctx: TrustedTenantContext, userId: string): Promise<User | null> {
    const u = this.users.get(userId);
    return u && u.tenantId === ctx.tenantId ? u : null;
  }
  public async findByEmail(ctx: TrustedTenantContext, email: string): Promise<User | null> {
    for (const u of this.users.values()) {
      if (u.tenantId === ctx.tenantId && u.email === email) return u;
    }
    return null;
  }
  public async listByTenant(
    ctx: TrustedTenantContext,
    filter: ListUsersFilter,
  ): Promise<PaginatedUsers> {
    const items = [...this.users.values()].filter(
      (u) => u.tenantId === ctx.tenantId && (!filter.status || u.status === filter.status),
    );
    return { items, totalItems: items.length };
  }
  public async update(_ctx: TrustedTenantContext, user: User): Promise<void> {
    this.users.set(user.id, user);
  }
  public async createExternalIdentity(
    _ctx: TrustedTenantContext,
    identity: ExternalIdentity,
  ): Promise<void> {
    this.externals.set(identity.id, identity);
  }
  public async findExternalIdentityBySubject(
    ctx: TrustedTenantContext,
    providerId: string,
    providerSubject: string,
  ): Promise<ExternalIdentity | null> {
    for (const e of this.externals.values()) {
      if (
        e.tenantId === ctx.tenantId &&
        e.providerId === providerId &&
        e.providerSubject === providerSubject
      ) {
        return e;
      }
    }
    return null;
  }
  public async listExternalIdentitiesByUser(
    ctx: TrustedTenantContext,
    userId: string,
  ): Promise<ExternalIdentity[]> {
    return [...this.externals.values()].filter(
      (e) => e.tenantId === ctx.tenantId && e.userId === userId,
    );
  }
  public async updateExternalIdentity(
    _ctx: TrustedTenantContext,
    identity: ExternalIdentity,
  ): Promise<void> {
    this.externals.set(identity.id, identity);
  }
  public async deleteExternalIdentity(
    ctx: TrustedTenantContext,
    userId: string,
    externalIdentityId: string,
  ): Promise<boolean> {
    const e = this.externals.get(externalIdentityId);
    if (!e || e.tenantId !== ctx.tenantId || e.userId !== userId) return false;
    return this.externals.delete(externalIdentityId);
  }
}

class InMemorySessionRepo implements SessionRepositoryPort {
  public readonly sessions = new Map<string, UserSession>();
  public readonly tokens = new Map<string, RefreshToken>();

  public async createSessionWithRefreshToken(
    _ctx: TrustedTenantContext,
    session: UserSession,
    refreshToken: RefreshToken,
  ): Promise<void> {
    this.sessions.set(session.id, session);
    this.tokens.set(refreshToken.id, refreshToken);
  }
  public async findSessionById(
    ctx: TrustedTenantContext,
    sessionId: string,
  ): Promise<UserSession | null> {
    const s = this.sessions.get(sessionId);
    return s && s.tenantId === ctx.tenantId ? s : null;
  }
  public async findSessionByIdLookup(sessionId: string): Promise<UserSession | null> {
    return this.sessions.get(sessionId) ?? null;
  }
  public async listSessionsByUser(
    ctx: TrustedTenantContext,
    userId: string,
  ): Promise<UserSession[]> {
    return [...this.sessions.values()].filter(
      (s) => s.tenantId === ctx.tenantId && s.userId === userId,
    );
  }
  public async touchSession(
    ctx: TrustedTenantContext,
    sessionId: string,
    idleTimeoutSeconds: number,
  ): Promise<void> {
    const s = await this.findSessionById(ctx, sessionId);
    if (s) s.touch(idleTimeoutSeconds);
  }
  public async revokeSession(
    ctx: TrustedTenantContext,
    sessionId: string,
    reason: string,
  ): Promise<void> {
    const s = await this.findSessionById(ctx, sessionId);
    if (s) s.revoke(reason);
    for (const t of this.tokens.values()) {
      if (t.sessionId === sessionId) {
        (t as unknown as { props: { revokedAt: Date } }).props.revokedAt = new Date();
      }
    }
  }
  public async revokeAllUserSessions(
    ctx: TrustedTenantContext,
    userId: string,
    reason: string,
  ): Promise<string[]> {
    const revoked: string[] = [];
    for (const s of this.sessions.values()) {
      if (s.tenantId === ctx.tenantId && s.userId === userId && s.revokedAt === null) {
        s.revoke(reason);
        revoked.push(s.id);
      }
    }
    return revoked;
  }
  public async findRefreshTokenByHashLookup(tokenHash: string): Promise<RefreshToken | null> {
    for (const t of this.tokens.values()) {
      if (t.tokenHash === tokenHash) return t;
    }
    return null;
  }
  public async rotateRefreshToken(
    _ctx: TrustedTenantContext,
    oldTokenId: string,
    newToken: RefreshToken,
    idleTimeoutSeconds: number,
  ): Promise<void> {
    const old = this.tokens.get(oldTokenId);
    if (old) {
      const mutable = old as unknown as {
        props: { usedAt: Date | null; replacedByTokenId: string | null };
      };
      mutable.props.usedAt = new Date();
      mutable.props.replacedByTokenId = newToken.id;
    }
    this.tokens.set(newToken.id, newToken);
    const s = this.sessions.get(newToken.sessionId);
    if (s) s.touch(idleTimeoutSeconds);
  }
  public async revokeRefreshTokenFamily(
    _ctx: TrustedTenantContext,
    tokenFamilyId: string,
    sessionId: string,
    reason: string,
  ): Promise<void> {
    for (const t of this.tokens.values()) {
      if (t.tokenFamilyId === tokenFamilyId) {
        (t as unknown as { props: { revokedAt: Date } }).props.revokedAt = new Date();
      }
    }
    const s = this.sessions.get(sessionId);
    if (s) s.revoke(reason);
  }
}

class InMemoryAuditRepo implements AuthAuditRepositoryPort {
  public readonly events: AuthAuditRecord[] = [];
  public async record(event: AuthAuditRecord): Promise<void> {
    this.events.push(event);
  }
  public async listByTenant(ctx: TrustedTenantContext) {
    const items = this.events.filter((e) => e.tenantId === ctx.tenantId);
    return { items, totalItems: items.length };
  }
}

describe('Identity, Session Rotation, Reuse Detection & JIT Provisioning', () => {
  const tenantId = '11111111-1111-4111-8111-111111111111';
  const providerId = '99999999-9999-4999-8999-999999999999';

  function createHarness(policyOverrides: Partial<TenantPolicySnapshot> = {}) {
    const userRepo = new InMemoryUserRepo();
    const sessionRepo = new InMemorySessionRepo();
    const auditRepo = new InMemoryAuditRepo();
    const store = new InMemoryEphemeralStore();
    const hasher = new Argon2PasswordHasher();
    const jwt = new JwtTokenService({
      signingSecret: 'test-signing-secret-with-at-least-32-characters!!',
      issuer: 'https://identity.enterprise.local',
      audience: 'enterprise-identity-api',
      accessTokenTtlSeconds: 900,
    });

    const policy: TenantPolicySnapshot = {
      tenantId,
      slug: 'acme',
      status: 'ACTIVE',
      allowLocalAuth: true,
      enforceSso: false,
      requireMfa: false,
      allowedAuthMethods: ['LOCAL', 'OIDC', 'SAML'],
      sessionTtlSeconds: 3600,
      idleTimeoutSeconds: 1800,
      jitProvisioningEnabled: true,
      ...policyOverrides,
    };

    const policyReader: TenantPolicyReaderPort = {
      async getTenantPolicy(id) {
        return id === tenantId ? policy : null;
      },
      async getTenantPolicyBySlug(slug) {
        return slug === 'acme' ? policy : null;
      },
    };

    const issuance = new SessionIssuanceService(sessionRepo, jwt, store, 7);
    const createUser = new CreateUserUseCase(userRepo, hasher, auditRepo);
    const localLogin = new LocalLoginUseCase(policyReader, userRepo, hasher, issuance, auditRepo);
    const refresh = new RefreshTokenUseCase(
      policyReader,
      userRepo,
      sessionRepo,
      jwt,
      store,
      auditRepo,
      7,
    );
    const transitionStatus = new TransitionUserStatusUseCase(
      userRepo,
      sessionRepo,
      store,
      auditRepo,
    );
    const federatedLogin = new CompleteFederatedLoginUseCase(
      policyReader,
      userRepo,
      issuance,
      auditRepo,
    );

    return {
      userRepo,
      sessionRepo,
      auditRepo,
      createUser,
      localLogin,
      refresh,
      transitionStatus,
      federatedLogin,
    };
  }

  it('authenticates locally, rotates refresh tokens, and revokes family on token reuse', async () => {
    const h = createHarness();
    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: 'platform_admin',
      correlationId: 'corr-1',
    });

    await h.createUser.execute(ctx, {
      email: 'alice@acme.com',
      password: 'CorrectHorseBattery99!',
      displayName: 'Alice',
      emailVerified: true,
    });

    const loginResult = await h.localLogin.execute({
      tenantSlug: 'acme',
      email: 'alice@acme.com',
      password: 'CorrectHorseBattery99!',
      correlationId: 'corr-2',
    });
    expect(loginResult.accessToken).toBeTruthy();
    expect(loginResult.refreshToken).toBeTruthy();

    // Rotate refresh token once -> succeeds
    const rotated = await h.refresh.execute({
      refreshToken: loginResult.refreshToken,
      correlationId: 'corr-3',
    });
    expect(rotated.refreshToken).not.toBe(loginResult.refreshToken);

    // Reusing the already-rotated token triggers reuse detection & revokes session
    await expect(
      h.refresh.execute({
        refreshToken: loginResult.refreshToken,
        correlationId: 'corr-4',
      }),
    ).rejects.toThrow(/reuse detected/);

    const session = await h.sessionRepo.findSessionById(ctx, loginResult.sessionId);
    expect(session?.revokedAt).not.toBeNull();
    expect(h.auditRepo.events.some((e) => e.eventType === 'TOKEN_REFRESH_REUSE_DETECTED')).toBe(
      true,
    );

    // Even the newer rotated token from the compromised family is now rejected
    const hashedRotated = sha256Hex(rotated.refreshToken);
    const rotatedRecord = await h.sessionRepo.findRefreshTokenByHashLookup(hashedRotated);
    expect(rotatedRecord?.revokedAt).not.toBeNull();
  });

  it('revokes all active sessions when a user is disabled', async () => {
    const h = createHarness();
    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: 'platform_admin',
      correlationId: 'corr-1',
    });

    const user = await h.createUser.execute(ctx, {
      email: 'bob@acme.com',
      password: 'BobPassword123!',
    });

    const login = await h.localLogin.execute({
      tenantId,
      email: 'bob@acme.com',
      password: 'BobPassword123!',
      correlationId: 'corr-2',
    });

    await h.transitionStatus.execute(ctx, user.id, {
      status: 'DISABLED',
      reason: 'Offboarding',
    });

    const session = await h.sessionRepo.findSessionById(ctx, login.sessionId);
    expect(session?.revokedAt).not.toBeNull();

    await expect(
      h.localLogin.execute({
        tenantId,
        email: 'bob@acme.com',
        password: 'BobPassword123!',
        correlationId: 'corr-3',
      }),
    ).rejects.toThrow(/DISABLED/);
  });

  it('enforces JIT provisioning policy, MFA policy, and verified-email account linking', async () => {
    const hNoJit = createHarness({ jitProvisioningEnabled: false });
    await expect(
      hNoJit.federatedLogin.execute({
        tenantId,
        providerId,
        protocol: 'OIDC',
        providerSubject: 'ext-1',
        email: 'newuser@acme.com',
        emailVerified: true,
        mfaVerified: true,
        attributes: {},
        correlationId: 'corr-1',
      }),
    ).rejects.toThrow(/Just-in-time user provisioning is disabled/);

    const hMfa = createHarness({ requireMfa: true, jitProvisioningEnabled: true });
    await expect(
      hMfa.federatedLogin.execute({
        tenantId,
        providerId,
        protocol: 'OIDC',
        providerSubject: 'ext-1',
        email: 'newuser@acme.com',
        emailVerified: true,
        mfaVerified: false,
        attributes: {},
        correlationId: 'corr-2',
      }),
    ).rejects.toThrow(/MFA verification/);

    const success = await hMfa.federatedLogin.execute({
      tenantId,
      providerId,
      protocol: 'OIDC',
      providerSubject: 'ext-1',
      email: 'newuser@acme.com',
      emailVerified: true,
      displayName: 'New User',
      mfaVerified: true,
      attributes: { groups: ['Admins'] },
      correlationId: 'corr-3',
    });
    expect(success.user.email).toBe('newuser@acme.com');
    expect(hMfa.userRepo.externals.size).toBe(1);
  });
});
