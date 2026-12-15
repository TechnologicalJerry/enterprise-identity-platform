import { createSuccessResponse, UnauthorizedError, type ApiMeta } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  AllowedAttributeTargetField,
  AttributeMapping,
  AttributeTransformation,
  GroupRoleMapping,
} from '../../domain/entities/mapping.entity.js';
import type { AuthorizationServiceContainer } from '../../infrastructure/di/container.js';

function buildMeta(request: FastifyRequest): ApiMeta {
  return {
    requestId: request.id,
    correlationId: request.correlationId,
    timestamp: new Date().toISOString(),
  };
}

function buildTenantContext(request: FastifyRequest, tenantId: string): TrustedTenantContext {
  return TrustedTenantContext.createTrusted({
    tenantId,
    source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
    correlationId: request.correlationId,
    actorId: request.authPrincipal?.actorId,
  });
}

function toGroupMappingDto(m: GroupRoleMapping) {
  return {
    id: m.id,
    tenantId: m.tenantId,
    providerId: m.providerId,
    externalGroupIdentifier: m.externalGroupIdentifier,
    groupId: m.groupId,
    roleId: m.roleId,
    priority: m.priority,
    enabled: m.enabled,
    createdAt: m.createdAt.toISOString(),
    updatedAt: m.updatedAt.toISOString(),
  };
}

function toAttributeMappingDto(m: AttributeMapping) {
  return {
    id: m.id,
    tenantId: m.tenantId,
    providerId: m.providerId,
    sourceAttribute: m.sourceAttribute,
    targetField: m.targetField,
    required: m.required,
    defaultValue: m.defaultValue,
    transformation: m.transformation,
    version: m.version,
    enabled: m.enabled,
    createdAt: m.createdAt.toISOString(),
    updatedAt: m.updatedAt.toISOString(),
  };
}

export class AuthorizationController {
  public constructor(private readonly container: AuthorizationServiceContainer) {}

  public async listPermissions(request: FastifyRequest, reply: FastifyReply) {
    const perms = await this.container.manageRolesUseCase.listPermissions();
    return reply.status(200).send(createSuccessResponse(perms, buildMeta(request)));
  }

  public async listRoles(request: FastifyRequest, reply: FastifyReply, tenantId: string) {
    const ctx = buildTenantContext(request, tenantId);
    const roles = await this.container.manageRolesUseCase.listRoles(ctx);
    return reply.status(200).send(createSuccessResponse(roles, buildMeta(request)));
  }

  public async getRole(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; roleId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const role = await this.container.manageRolesUseCase.getRole(ctx, params.roleId);
    return reply.status(200).send(createSuccessResponse(role, buildMeta(request)));
  }

  public async createRole(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: { slug: string; name: string; description?: string | undefined; permissions: string[] },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const actorPerms = request.authPrincipal?.permissions ?? new Set<string>();
    const created = await this.container.manageRolesUseCase.createCustomRole(ctx, actorPerms, body);
    return reply.status(201).send(createSuccessResponse(created, buildMeta(request)));
  }

  public async updateRole(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; roleId: string },
    body: {
      name?: string | undefined;
      description?: string | undefined;
      permissions?: string[] | undefined;
    },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const actorPerms = request.authPrincipal?.permissions ?? new Set<string>();
    const updated = await this.container.manageRolesUseCase.updateCustomRole(
      ctx,
      params.roleId,
      actorPerms,
      body,
    );
    return reply.status(200).send(createSuccessResponse(updated, buildMeta(request)));
  }

  public async deleteRole(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; roleId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    await this.container.manageRolesUseCase.deleteCustomRole(ctx, params.roleId);
    return reply.status(200).send(createSuccessResponse({ deleted: true }, buildMeta(request)));
  }

  public async listUserRoles(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const assignments = await this.container.manageRolesUseCase.listUserRoles(ctx, params.userId);
    return reply.status(200).send(
      createSuccessResponse(
        assignments.map((a) => ({
          ...a,
          createdAt: a.createdAt.toISOString(),
        })),
        buildMeta(request),
      ),
    );
  }

  public async assignRole(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string },
    body: { roleId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const actorPerms = request.authPrincipal?.permissions ?? new Set<string>();
    await this.container.manageRolesUseCase.assignRoleToUser(
      ctx,
      actorPerms,
      params.userId,
      body.roleId,
    );
    return reply.status(201).send(createSuccessResponse({ assigned: true }, buildMeta(request)));
  }

  public async removeRole(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; userId: string; roleId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const actorPerms = request.authPrincipal?.permissions ?? new Set<string>();
    await this.container.manageRolesUseCase.removeRoleFromUser(
      ctx,
      actorPerms,
      params.userId,
      params.roleId,
    );
    return reply.status(200).send(createSuccessResponse({ removed: true }, buildMeta(request)));
  }

  public async myEffectiveAccess(request: FastifyRequest, reply: FastifyReply) {
    const principal = request.authPrincipal;
    if (!principal || principal.kind !== 'user_session' || !principal.tenantId) {
      throw new UnauthorizedError('Authenticated user session is required');
    }
    const access = await this.container.evaluator.getEffectiveAccess(
      principal.tenantId,
      principal.actorId,
      request.correlationId,
    );
    return reply.status(200).send(
      createSuccessResponse(
        {
          userId: principal.actorId,
          tenantId: principal.tenantId,
          roles: access.roles,
          permissions: access.permissions,
        },
        buildMeta(request),
      ),
    );
  }

  public async createGroupMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: {
      providerId?: string | null | undefined;
      externalGroupIdentifier: string;
      groupId?: string | null | undefined;
      roleId: string;
      priority: number;
      enabled: boolean;
    },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const created = await this.container.manageMappingsUseCase.createGroupMapping(ctx, body);
    return reply
      .status(201)
      .send(createSuccessResponse(toGroupMappingDto(created), buildMeta(request)));
  }

  public async listGroupMappings(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    query: { providerId?: string | undefined },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const items = await this.container.manageMappingsUseCase.listGroupMappings(
      ctx,
      query.providerId,
    );
    return reply
      .status(200)
      .send(createSuccessResponse(items.map(toGroupMappingDto), buildMeta(request)));
  }

  public async updateGroupMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; mappingId: string },
    body: {
      externalGroupIdentifier?: string | undefined;
      roleId?: string | undefined;
      priority?: number | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const updated = await this.container.manageMappingsUseCase.updateGroupMapping(
      ctx,
      params.mappingId,
      body,
    );
    return reply
      .status(200)
      .send(createSuccessResponse(toGroupMappingDto(updated), buildMeta(request)));
  }

  public async deleteGroupMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; mappingId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    await this.container.manageMappingsUseCase.deleteGroupMapping(ctx, params.mappingId);
    return reply.status(200).send(createSuccessResponse({ deleted: true }, buildMeta(request)));
  }

  public async createAttributeMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    body: {
      providerId: string;
      sourceAttribute: string;
      targetField: AllowedAttributeTargetField;
      required: boolean;
      defaultValue?: string | null | undefined;
      transformation: AttributeTransformation;
      enabled: boolean;
    },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const created = await this.container.manageMappingsUseCase.createAttributeMapping(ctx, body);
    return reply
      .status(201)
      .send(createSuccessResponse(toAttributeMappingDto(created), buildMeta(request)));
  }

  public async listAttributeMappings(
    request: FastifyRequest,
    reply: FastifyReply,
    tenantId: string,
    query: { providerId?: string | undefined },
  ) {
    const ctx = buildTenantContext(request, tenantId);
    const items = await this.container.manageMappingsUseCase.listAttributeMappings(
      ctx,
      query.providerId,
    );
    return reply
      .status(200)
      .send(createSuccessResponse(items.map(toAttributeMappingDto), buildMeta(request)));
  }

  public async updateAttributeMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; mappingId: string },
    body: {
      sourceAttribute?: string | undefined;
      targetField?: AllowedAttributeTargetField | undefined;
      required?: boolean | undefined;
      defaultValue?: string | null | undefined;
      transformation?: AttributeTransformation | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    const updated = await this.container.manageMappingsUseCase.updateAttributeMapping(
      ctx,
      params.mappingId,
      body,
    );
    return reply
      .status(200)
      .send(createSuccessResponse(toAttributeMappingDto(updated), buildMeta(request)));
  }

  public async deleteAttributeMapping(
    request: FastifyRequest,
    reply: FastifyReply,
    params: { tenantId: string; mappingId: string },
  ) {
    const ctx = buildTenantContext(request, params.tenantId);
    await this.container.manageMappingsUseCase.deleteAttributeMapping(ctx, params.mappingId);
    return reply.status(200).send(createSuccessResponse({ deleted: true }, buildMeta(request)));
  }
}
