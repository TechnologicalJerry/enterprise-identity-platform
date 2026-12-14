import { createSuccessResponse, UnauthorizedError, type ApiMeta } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { UserStatus } from '../../domain/entities/user.entity.js';
import type { IdentityServiceContainer } from '../../infrastructure/di/container.js';
import {
  clearAuthCookies,
  REFRESH_TOKEN_COOKIE,
  setAuthCookies,
  type AuthCookieOptions,
} from '../cookies.js';
import { buildTrustedTenantContext } from '../middleware/auth.middleware.js';

function buildMeta(request: FastifyRequest, pagination?: ApiMeta['pagination']): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
    ...(pagination ? { pagination } : {}),
  };
}

export class IdentityController {
  public constructor(
    private readonly container: IdentityServiceContainer,
    private readonly cookieOptions: AuthCookieOptions,
  ) {}

  public async createUser(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: {
      email: string;
      password?: string | undefined;
      displayName?: string | null | undefined;
      givenName?: string | null | undefined;
      familyName?: string | null | undefined;
      emailVerified?: boolean | undefined;
      status?: UserStatus | undefined;
      profile?: Record<string, unknown> | undefined;
    },
  ) {
    const ctx = buildTrustedTenantContext(request, tenantId);
    const user = await this.container.createUserUseCase.execute(ctx, body);
    return reply.status(201).send(createSuccessResponse(user, buildMeta(request)));
  }

  public async listUsers(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    query: { page: number; pageSize: number; status?: UserStatus | undefined },
  ) {
    const ctx = buildTrustedTenantContext(request, tenantId);
    const result = await this.container.listUsersUseCase.execute(ctx, query);
    return reply
      .status(200)
      .send(createSuccessResponse(result.items, buildMeta(request, result.pagination)));
  }

  public async getUser(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
  ) {
    const ctx = buildTrustedTenantContext(request, params.tenantId);
    const result = await this.container.getUserUseCase.execute(ctx, params.userId);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async updateUser(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
    body: {
      displayName?: string | null | undefined;
      givenName?: string | null | undefined;
      familyName?: string | null | undefined;
      emailVerified?: boolean | undefined;
      password?: string | undefined;
      profile?: Record<string, unknown> | undefined;
    },
  ) {
    const ctx = buildTrustedTenantContext(request, params.tenantId);
    const user = await this.container.updateUserProfileUseCase.execute(ctx, params.userId, body);
    return reply.status(200).send(createSuccessResponse(user, buildMeta(request)));
  }

  public async transitionUserStatus(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
    body: { status: UserStatus; reason?: string | undefined },
  ) {
    const ctx = buildTrustedTenantContext(request, params.tenantId);
    const user = await this.container.transitionUserStatusUseCase.execute(ctx, params.userId, body);
    return reply.status(200).send(createSuccessResponse(user, buildMeta(request)));
  }

  public async linkExternalIdentity(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
    body: {
      providerId: string;
      providerSubject: string;
      email?: string | null | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ) {
    const ctx = buildTrustedTenantContext(request, params.tenantId);
    const linked = await this.container.linkExternalIdentityUseCase.execute(
      ctx,
      params.userId,
      body,
    );
    return reply.status(201).send(createSuccessResponse(linked, buildMeta(request)));
  }

  public async localLogin(
    request: FastifyRequest,
    reply: FastifyReply,
    body: {
      tenantId?: string | undefined;
      tenantSlug?: string | undefined;
      email: string;
      password: string;
    },
  ) {
    const result = await this.container.localLoginUseCase.execute({
      tenantId: body.tenantId,
      tenantSlug: body.tenantSlug,
      email: body.email,
      password: body.password,
      correlationId: request.correlationId,
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
    });

    setAuthCookies(reply, result, this.cookieOptions);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async refreshToken(
    request: FastifyRequest,
    reply: FastifyReply,
    body: { refreshToken?: string | undefined },
  ) {
    const token = body.refreshToken ?? request.cookies[REFRESH_TOKEN_COOKIE];
    if (!token) {
      throw new UnauthorizedError('Refresh token is required');
    }

    try {
      const result = await this.container.refreshTokenUseCase.execute({
        refreshToken: token,
        correlationId: request.correlationId,
        ipAddress: request.ip,
        userAgent: request.headers['user-agent'] ?? null,
      });
      setAuthCookies(reply, result, this.cookieOptions);
      return await reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
    } catch (err) {
      clearAuthCookies(reply, this.cookieOptions);
      throw err;
    }
  }

  public async logout(request: FastifyRequest, reply: FastifyReply) {
    const authUser = request.authUser;
    if (!authUser) {
      throw new UnauthorizedError('Authentication is required');
    }
    await this.container.logoutUseCase.execute(authUser);
    clearAuthCookies(reply, this.cookieOptions);
    return reply.status(200).send(createSuccessResponse({ loggedOut: true }, buildMeta(request)));
  }

  public async me(request: FastifyRequest, reply: FastifyReply) {
    const authUser = request.authUser;
    if (!authUser) {
      throw new UnauthorizedError('Authentication is required');
    }
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: authUser.tenantId,
      source: 'auth_token',
      correlationId: request.correlationId,
      actorId: authUser.userId,
    });
    const profile = await this.container.getUserUseCase.execute(ctx, authUser.userId);
    return reply.status(200).send(
      createSuccessResponse(
        {
          userId: authUser.userId,
          tenantId: authUser.tenantId,
          sessionId: authUser.sessionId,
          authMethod: authUser.authMethod,
          mfaVerified: authUser.mfaVerified,
          user: profile.user,
        },
        buildMeta(request),
      ),
    );
  }

  public async listMySessions(request: FastifyRequest, reply: FastifyReply) {
    const authUser = request.authUser;
    if (!authUser) {
      throw new UnauthorizedError('Authentication is required');
    }
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: authUser.tenantId,
      source: 'auth_token',
      correlationId: request.correlationId,
      actorId: authUser.userId,
    });
    const sessions = await this.container.listUserSessionsUseCase.execute(ctx, authUser.userId);
    return reply.status(200).send(createSuccessResponse(sessions, buildMeta(request)));
  }

  public async revokeMySession(request: FastifyRequest, reply: FastifyReply, sessionId: string) {
    const authUser = request.authUser;
    if (!authUser) {
      throw new UnauthorizedError('Authentication is required');
    }
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: authUser.tenantId,
      source: 'auth_token',
      correlationId: request.correlationId,
      actorId: authUser.userId,
    });
    await this.container.revokeSessionUseCase.execute(ctx, sessionId);
    if (sessionId === authUser.sessionId) {
      clearAuthCookies(reply, this.cookieOptions);
    }
    return reply.status(200).send(createSuccessResponse({ revoked: true }, buildMeta(request)));
  }

  public async listAuthAuditEvents(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    query: { page: number; pageSize: number; eventType?: string | undefined },
  ) {
    const ctx = buildTrustedTenantContext(request, tenantId);
    const result = await this.container.listAuthAuditEventsUseCase.execute(ctx, query);
    return reply
      .status(200)
      .send(createSuccessResponse(result.items, buildMeta(request, result.pagination)));
  }
}
