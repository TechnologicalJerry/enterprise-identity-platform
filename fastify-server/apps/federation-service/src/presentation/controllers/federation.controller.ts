import { constantTimeEquals } from '@eip/security';
import {
  createSuccessResponse,
  ForbiddenError,
  TenantIsolationError,
  UnauthorizedError,
  type ApiMeta,
} from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  IdentityProviderConfig,
  ProviderProtocol,
  ProviderType,
} from '../../domain/entities/identity-provider.entity.js';
import type { FederatedAuthResult } from '../../application/interfaces/federated-login.port.js';
import type { ProviderSecretsInput } from '../../application/use-cases/manage-identity-provider.use-case.js';
import type { FederationServiceContainer } from '../../infrastructure/di/container.js';

function buildMeta(request: FastifyRequest): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
  };
}

export function createFederationPlatformAdminPreHandler(expectedApiKey: string) {
  return async function verifyPlatformAdmin(request: FastifyRequest): Promise<void> {
    const apiKeyHeader = request.headers['x-platform-api-key'];
    const authHeader = request.headers.authorization;
    const presented =
      typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0
        ? apiKeyHeader.trim()
        : typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
          ? authHeader.slice('Bearer '.length).trim()
          : undefined;

    if (!presented) {
      throw new UnauthorizedError('Platform administrator credential is required');
    }
    if (!constantTimeEquals(presented, expectedApiKey)) {
      throw new ForbiddenError('Invalid platform administrator credential');
    }
  };
}

function buildTenantContext(request: FastifyRequest, tenantId: string): TrustedTenantContext {
  const headerTenantId = request.headers['x-tenant-id'];
  if (typeof headerTenantId === 'string' && headerTenantId.trim().length > 0) {
    if (headerTenantId.trim().toLowerCase() !== tenantId.toLowerCase()) {
      throw new TenantIsolationError('Header x-tenant-id does not match requested tenant resource');
    }
  }
  return TrustedTenantContext.createTrusted({
    tenantId,
    source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
    correlationId: request.correlationId,
    actorId: request.authPrincipal?.actorId ?? 'platform-admin',
  });
}

export class FederationController {
  private readonly allowedRedirectOrigins: Set<string>;

  public constructor(
    private readonly container: FederationServiceContainer,
    private readonly publicBaseUrl: string,
    allowedOrigins: readonly string[],
    private readonly onFederatedAuthResult?: (
      reply: FastifyReply,
      result: FederatedAuthResult,
    ) => void,
  ) {
    this.allowedRedirectOrigins = new Set(allowedOrigins.map((o) => o.toLowerCase()));
  }

  private assertSafePostLoginRedirect(redirectUrl?: string): void {
    if (!redirectUrl) return;
    const parsed = new URL(redirectUrl);
    if (
      this.allowedRedirectOrigins.size > 0 &&
      !this.allowedRedirectOrigins.has(parsed.origin.toLowerCase())
    ) {
      throw new ForbiddenError('redirectAfterLogin origin is not in CORS_ORIGINS allowlist');
    }
  }

  public async createProvider(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: {
      name: string;
      providerType: ProviderType;
      protocol: ProviderProtocol;
      enabled: boolean;
      isDefault: boolean;
      issuer?: string | null | undefined;
      config: IdentityProviderConfig;
      domainIds?: string[] | undefined;
      secrets?: ProviderSecretsInput | undefined;
    },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const created = await this.container.manageProviderUseCase.create(ctx, body);
    return reply.status(201).send(createSuccessResponse(created, buildMeta(request)));
  }

  public async listProviders(request: FastifyRequest, reply: FastifyReply, tenantId: string) {
    const ctx = buildTenantContext(request, tenantId);
    const providers = await this.container.manageProviderUseCase.list(ctx);
    return reply.status(200).send(createSuccessResponse(providers, buildMeta(request)));
  }

  public async getProvider(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; providerId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const provider = await this.container.manageProviderUseCase.getById(ctx, params.providerId);
    return reply.status(200).send(createSuccessResponse(provider, buildMeta(request)));
  }

  public async updateProvider(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; providerId: string },
    body: {
      name?: string | undefined;
      enabled?: boolean | undefined;
      isDefault?: boolean | undefined;
      issuer?: string | null | undefined;
      config?: IdentityProviderConfig | undefined;
      domainIds?: string[] | undefined;
      secrets?: ProviderSecretsInput | undefined;
    },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const updated = await this.container.manageProviderUseCase.update(ctx, params.providerId, body);
    return reply.status(200).send(createSuccessResponse(updated, buildMeta(request)));
  }

  public async deleteProvider(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; providerId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    await this.container.manageProviderUseCase.delete(ctx, params.providerId);
    return reply.status(200).send(createSuccessResponse({ deleted: true }, buildMeta(request)));
  }

  public async testProvider(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; providerId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const result = await this.container.manageProviderUseCase.testConnectivity(
      ctx,
      params.providerId,
    );
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async discoverEmailFirst(
    request: FastifyRequest,
    reply: FastifyReply,
    body: { email: string },
  ) {
    const result = await this.container.emailFirstDiscoverUseCase.execute(body.email);
    if (!result) {
      return reply
        .status(200)
        .send(createSuccessResponse({ strategy: 'UNKNOWN' as const }, buildMeta(request)));
    }
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async initiateSso(
    request: FastifyRequest,
    reply: FastifyReply,
    body: {
      email?: string | undefined;
      providerId?: string | undefined;
      redirectAfterLogin?: string | undefined;
    },
  ) {
    this.assertSafePostLoginRedirect(body.redirectAfterLogin);
    const result = await this.container.initiateSsoUseCase.execute({
      email: body.email,
      providerId: body.providerId,
      redirectAfterLogin: body.redirectAfterLogin,
      correlationId: request.correlationId,
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
    });
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async handleOidcCallback(
    request: FastifyRequest,
    reply: FastifyReply,
    providerId: string,
    query: {
      code?: string | undefined;
      state: string;
      error?: string | undefined;
      error_description?: string | undefined;
    },
  ) {
    if (query.error) {
      throw new UnauthorizedError(
        `Identity provider returned error '${query.error}': ${query.error_description ?? 'no details'}`,
      );
    }

    const fullCallbackUrl = `${this.publicBaseUrl.replace(/\/+$/, '')}${request.url}`;
    const { authResult, redirectAfterLogin } =
      await this.container.handleOidcCallbackUseCase.execute({
        providerId,
        state: query.state,
        fullCallbackUrl,
        correlationId: request.correlationId,
        ipAddress: request.ip,
        userAgent: request.headers['user-agent'] ?? null,
      });

    if (this.onFederatedAuthResult) {
      this.onFederatedAuthResult(reply, authResult);
    }

    if (redirectAfterLogin) {
      this.assertSafePostLoginRedirect(redirectAfterLogin);
      return reply.redirect(redirectAfterLogin);
    }

    return reply.status(200).send(createSuccessResponse(authResult, buildMeta(request)));
  }

  public async handleOidcLogout(
    request: FastifyRequest,
    reply: FastifyReply,
    providerId: string,
    query: {
      post_logout_redirect_uri?: string | undefined;
      id_token_hint?: string | undefined;
      state?: string | undefined;
    },
  ) {
    this.assertSafePostLoginRedirect(query.post_logout_redirect_uri);
    const logoutUrl = await this.container.metadataAndLogoutUseCase.buildOidcLogoutUrl({
      providerId,
      postLogoutRedirectUri: query.post_logout_redirect_uri,
      idTokenHint: query.id_token_hint,
      state: query.state,
    });
    return reply.status(200).send(createSuccessResponse({ logoutUrl }, buildMeta(request)));
  }

  public async handleOidcBackchannelLogout(
    request: FastifyRequest,
    reply: FastifyReply,
    providerId: string,
    body: { logout_token: string },
  ) {
    const result = await this.container.metadataAndLogoutUseCase.handleOidcBackchannelLogout({
      providerId,
      logoutToken: body.logout_token,
      correlationId: request.correlationId,
    });
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async getSamlMetadata(_request: FastifyRequest, reply: FastifyReply, providerId: string) {
    const xml = await this.container.metadataAndLogoutUseCase.getSamlSpMetadata(providerId);
    return reply.status(200).type('application/samlmetadata+xml').send(xml);
  }

  public async handleSamlAcs(
    request: FastifyRequest,
    reply: FastifyReply,
    providerId: string,
    body: { SAMLResponse: string; RelayState?: string | undefined },
  ) {
    const { authResult, redirectAfterLogin } = await this.container.handleSamlAcsUseCase.execute({
      providerId,
      samlResponse: body.SAMLResponse,
      relayState: body.RelayState,
      correlationId: request.correlationId,
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
    });

    if (this.onFederatedAuthResult) {
      this.onFederatedAuthResult(reply, authResult);
    }

    if (redirectAfterLogin) {
      this.assertSafePostLoginRedirect(redirectAfterLogin);
      return reply.redirect(redirectAfterLogin);
    }

    return reply.status(200).send(createSuccessResponse(authResult, buildMeta(request)));
  }

  public async handleSamlSlo(request: FastifyRequest, reply: FastifyReply, providerId: string) {
    const rawUrl = request.url;
    const qIdx = rawUrl.indexOf('?');
    const originalQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : undefined;
    const body =
      request.method === 'POST' && request.body && typeof request.body === 'object'
        ? (request.body as Record<string, string>)
        : undefined;

    const result = await this.container.metadataAndLogoutUseCase.handleSamlSlo({
      providerId,
      originalQuery,
      body,
      correlationId: request.correlationId,
    });

    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }
}
