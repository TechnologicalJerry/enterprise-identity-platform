import { createSuccessResponse, type ApiMeta } from '@eip/shared-kernel';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AuthMethod } from '../../domain/entities/tenant-settings.entity.js';
import type { IsolationTier, TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';
import type { TenantServiceContainer } from '../../infrastructure/di/container.js';
import { buildTrustedTenantContextFromRequest } from '../middleware/platform-auth.middleware.js';

function buildMeta(request: FastifyRequest, pagination?: ApiMeta['pagination']): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
    ...(pagination ? { pagination } : {}),
  };
}

export class TenantController {
  public constructor(private readonly container: TenantServiceContainer) {}

  public async create(
    request: FastifyRequest,
    reply: FastifyReply,
    body: {
      name: string;
      slug: string;
      organizationName: string;
      isolationTier?: IsolationTier | undefined;
    },
  ) {
    const result = await this.container.createTenantUseCase.execute({
      ...body,
      correlationId: request.correlationId,
    });
    return reply.status(201).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async list(
    request: FastifyRequest,
    reply: FastifyReply,
    query: { page: number; pageSize: number; status?: TenantStatus | undefined },
  ) {
    const result = await this.container.listTenantsUseCase.execute(query);
    return reply
      .status(200)
      .send(createSuccessResponse(result.items, buildMeta(request, result.pagination)));
  }

  public async getById(request: FastifyRequest, reply: FastifyReply, tenantId: string) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.getTenantUseCase.execute(ctx);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async update(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: { name?: string | undefined; organizationName?: string | undefined },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.updateTenantUseCase.execute(ctx, body);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async transitionStatus(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: { status: TenantStatus; reason?: string | undefined },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.transitionTenantStatusUseCase.execute(ctx, body);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async updateSettings(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: {
      allowLocalAuth?: boolean | undefined;
      enforceSso?: boolean | undefined;
      requireMfa?: boolean | undefined;
      allowedAuthMethods?: AuthMethod[] | undefined;
      sessionTtlSeconds?: number | undefined;
      idleTimeoutSeconds?: number | undefined;
      jitProvisioningEnabled?: boolean | undefined;
      metadata?: Record<string, unknown> | undefined;
    },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.updateTenantSettingsUseCase.execute(ctx, body);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }
}
