import { createSuccessResponse, type ApiMeta } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { ScimProtocolError } from '../../domain/errors/scim.errors.js';
import type { ScimPatchOperation } from '../../domain/services/scim-patch-engine.js';
import {
  getResourceTypes,
  getScimSchemas,
  getServiceProviderConfig,
} from '../../application/scim/scim-schemas.js';
import type { ScimGroupPayload } from '../../application/use-cases/scim-groups.use-case.js';
import type { ScimUserPayload } from '../../application/use-cases/scim-users.use-case.js';
import type { ProvisioningServiceContainer } from '../../infrastructure/di/container.js';

declare module 'fastify' {
  interface FastifyRequest {
    scimTenantContext?: TrustedTenantContext | undefined;
  }
}

function buildMeta(request: FastifyRequest, pagination?: ApiMeta['pagination']): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
    ...(pagination ? { pagination } : {}),
  };
}

function requireScimTenant(request: FastifyRequest): TrustedTenantContext {
  if (!request.scimTenantContext) {
    throw new ScimProtocolError(401, 'SCIM bearer authentication is required');
  }
  return request.scimTenantContext;
}

export class ProvisioningController {
  public constructor(
    private readonly container: ProvisioningServiceContainer,
    private readonly publicBaseUrl: string,
  ) {}

  // Admin Token & History Endpoints
  public async createToken(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: { name: string; expiresInDays?: number | undefined },
  ) {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
      correlationId: request.correlationId,
      actorId: request.authPrincipal?.actorId,
    });
    const token = await this.container.manageTokensUseCase.createToken(ctx, body);
    return reply.status(201).send(createSuccessResponse(token, buildMeta(request)));
  }

  public async listTokens(request: FastifyRequest, reply: FastifyReply, tenantId: string) {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
      correlationId: request.correlationId,
      actorId: request.authPrincipal?.actorId,
    });
    const tokens = await this.container.manageTokensUseCase.listTokens(ctx);
    return reply.status(200).send(createSuccessResponse(tokens, buildMeta(request)));
  }

  public async revokeToken(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; tokenId: string },
  ) {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: params.tenantId,
      source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
      correlationId: request.correlationId,
      actorId: request.authPrincipal?.actorId,
    });
    await this.container.manageTokensUseCase.revokeToken(ctx, params.tokenId);
    return reply.status(200).send(createSuccessResponse({ revoked: true }, buildMeta(request)));
  }

  public async listHistory(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    query: { page: number; pageSize: number },
  ) {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
      correlationId: request.correlationId,
      actorId: request.authPrincipal?.actorId,
    });
    const result = await this.container.listHistoryUseCase.execute(ctx, query.page, query.pageSize);
    return reply.status(200).send(
      createSuccessResponse(
        result.items.map((item) => ({
          ...item,
          occurredAt: item.occurredAt.toISOString(),
        })),
        buildMeta(request, result.pagination),
      ),
    );
  }

  // SCIM Discovery
  public async serviceProviderConfig(_request: FastifyRequest, reply: FastifyReply) {
    return reply
      .status(200)
      .type('application/scim+json')
      .send(getServiceProviderConfig(this.publicBaseUrl));
  }

  public async schemas(_request: FastifyRequest, reply: FastifyReply) {
    const schemas = getScimSchemas(this.publicBaseUrl);
    return reply
      .status(200)
      .type('application/scim+json')
      .send({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
        totalResults: schemas.length,
        startIndex: 1,
        itemsPerPage: schemas.length,
        Resources: schemas,
      });
  }

  public async schemaById(_request: FastifyRequest, reply: FastifyReply, id: string) {
    const schema = getScimSchemas(this.publicBaseUrl).find((s) => s.id === id);
    if (!schema) throw new ScimProtocolError(404, `Schema '${id}' not found`);
    return reply.status(200).type('application/scim+json').send(schema);
  }

  public async resourceTypes(_request: FastifyRequest, reply: FastifyReply) {
    const types = getResourceTypes(this.publicBaseUrl);
    return reply
      .status(200)
      .type('application/scim+json')
      .send({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
        totalResults: types.length,
        startIndex: 1,
        itemsPerPage: types.length,
        Resources: types,
      });
  }

  public async resourceTypeById(_request: FastifyRequest, reply: FastifyReply, id: string) {
    const rt = getResourceTypes(this.publicBaseUrl).find((t) => t.id === id);
    if (!rt) throw new ScimProtocolError(404, `ResourceType '${id}' not found`);
    return reply.status(200).type('application/scim+json').send(rt);
  }

  // SCIM Users
  public async createScimUser(request: FastifyRequest, reply: FastifyReply, body: ScimUserPayload) {
    const ctx = requireScimTenant(request);
    const idemp = request.headers['idempotency-key'];
    const res = await this.container.scimUsersUseCase.createUser(
      ctx,
      body,
      typeof idemp === 'string' ? idemp : undefined,
    );
    return reply.status(res.status).type('application/scim+json').send(res.body);
  }

  public async listScimUsers(
    request: FastifyRequest,
    reply: FastifyReply,
    query: {
      filter?: string | undefined;
      startIndex: number;
      count: number;
      attributes?: string | undefined;
      excludedAttributes?: string | undefined;
    },
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimUsersUseCase.listUsers(ctx, query);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async getScimUser(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    query: { attributes?: string | undefined; excludedAttributes?: string | undefined },
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimUsersUseCase.getUser(
      ctx,
      id,
      query.attributes,
      query.excludedAttributes,
    );
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async replaceScimUser(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    body: ScimUserPayload,
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimUsersUseCase.replaceUser(ctx, id, body);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async patchScimUser(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    body: { Operations: Array<{ op: string; path?: string | undefined; value?: unknown }> },
  ) {
    const ctx = requireScimTenant(request);
    const ops: ScimPatchOperation[] = body.Operations.map((o) => ({
      op: o.op.toLowerCase() as ScimPatchOperation['op'],
      path: o.path,
      value: o.value,
    }));
    const res = await this.container.scimUsersUseCase.patchUser(ctx, id, ops);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async deleteScimUser(request: FastifyRequest, reply: FastifyReply, id: string) {
    const ctx = requireScimTenant(request);
    await this.container.scimUsersUseCase.deleteUser(ctx, id);
    return reply.status(204).send();
  }

  // SCIM Groups
  public async createScimGroup(
    request: FastifyRequest,
    reply: FastifyReply,
    body: ScimGroupPayload,
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimGroupsUseCase.createGroup(ctx, body);
    return reply.status(201).type('application/scim+json').send(res);
  }

  public async listScimGroups(
    request: FastifyRequest,
    reply: FastifyReply,
    query: {
      filter?: string | undefined;
      startIndex: number;
      count: number;
      attributes?: string | undefined;
      excludedAttributes?: string | undefined;
    },
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimGroupsUseCase.listGroups(ctx, query);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async getScimGroup(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    query: { attributes?: string | undefined; excludedAttributes?: string | undefined },
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimGroupsUseCase.getGroup(
      ctx,
      id,
      query.attributes,
      query.excludedAttributes,
    );
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async replaceScimGroup(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    body: ScimGroupPayload,
  ) {
    const ctx = requireScimTenant(request);
    const res = await this.container.scimGroupsUseCase.replaceGroup(ctx, id, body);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async patchScimGroup(
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    body: { Operations: Array<{ op: string; path?: string | undefined; value?: unknown }> },
  ) {
    const ctx = requireScimTenant(request);
    const ops: ScimPatchOperation[] = body.Operations.map((o) => ({
      op: o.op.toLowerCase() as ScimPatchOperation['op'],
      path: o.path,
      value: o.value,
    }));
    const res = await this.container.scimGroupsUseCase.patchGroup(ctx, id, ops);
    return reply.status(200).type('application/scim+json').send(res);
  }

  public async deleteScimGroup(request: FastifyRequest, reply: FastifyReply, id: string) {
    const ctx = requireScimTenant(request);
    await this.container.scimGroupsUseCase.deleteGroup(ctx, id);
    return reply.status(204).send();
  }
}
