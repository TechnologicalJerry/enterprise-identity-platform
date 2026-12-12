import { createSuccessResponse, type ApiMeta } from '@eip/shared-kernel';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { TenantServiceContainer } from '../../infrastructure/di/container.js';
import { buildTrustedTenantContextFromRequest } from '../middleware/platform-auth.middleware.js';

function buildMeta(request: FastifyRequest): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
  };
}

export class DomainController {
  public constructor(private readonly container: TenantServiceContainer) {}

  public async register(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: { domainName: string },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.registerDomainUseCase.execute(ctx, body);
    return reply.status(201).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async listByTenant(request: FastifyRequest, reply: FastifyReply, tenantId: string) {
    const ctx = buildTrustedTenantContextFromRequest(request, tenantId);
    const result = await this.container.listTenantDomainsUseCase.execute(ctx);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async verify(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; domainId: string },
    body: { setAsPrimary?: boolean | undefined },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, params.tenantId);
    const result = await this.container.verifyDomainUseCase.execute(ctx, {
      domainId: params.domainId,
      setAsPrimary: body.setAsPrimary,
    });
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async revalidate(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; domainId: string },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, params.tenantId);
    const result = await this.container.revalidateDomainUseCase.execute(ctx, params.domainId);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async regenerateChallenge(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; domainId: string },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, params.tenantId);
    const result = await this.container.regenerateDomainChallengeUseCase.execute(
      ctx,
      params.domainId,
    );
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }

  public async delete(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; domainId: string },
  ) {
    const ctx = buildTrustedTenantContextFromRequest(request, params.tenantId);
    await this.container.deleteDomainUseCase.execute(ctx, params.domainId);
    return reply.status(200).send(createSuccessResponse({ deleted: true }, buildMeta(request)));
  }

  public async resolveVerified(
    request: FastifyRequest,
    reply: FastifyReply,
    query: { domain?: string | undefined; email?: string | undefined },
  ) {
    const result = await this.container.resolveVerifiedDomainUseCase.execute(query);
    return reply.status(200).send(createSuccessResponse(result, buildMeta(request)));
  }
}
