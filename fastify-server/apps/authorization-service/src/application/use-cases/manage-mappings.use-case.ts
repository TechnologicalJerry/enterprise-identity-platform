import { generateUuid } from '@eip/security';
import { NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  AttributeMapping,
  GroupRoleMapping,
  type AllowedAttributeTargetField,
  type AttributeTransformation,
} from '../../domain/entities/mapping.entity.js';
import type { AuthorizationRepositoryPort } from '../../domain/repositories/authorization.repository.js';
import type { AuthzAuditWriterPort } from '../interfaces/authz-audit.port.js';

export class ManageMappingsUseCase {
  public constructor(
    private readonly authzRepo: AuthorizationRepositoryPort,
    private readonly auditWriter: AuthzAuditWriterPort,
  ) {}

  public async createGroupMapping(
    context: TrustedTenantContext,
    input: {
      providerId?: string | null | undefined;
      externalGroupIdentifier: string;
      groupId?: string | null | undefined;
      roleId: string;
      priority?: number | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const role = await this.authzRepo.findRoleById(context, input.roleId);
    if (!role) {
      throw new NotFoundError('Role', input.roleId);
    }

    const mapping = GroupRoleMapping.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      providerId: input.providerId,
      externalGroupIdentifier: input.externalGroupIdentifier,
      groupId: input.groupId,
      roleId: input.roleId,
      priority: input.priority,
      enabled: input.enabled,
    });

    await this.authzRepo.createGroupRoleMapping(context, mapping);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'GROUP_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: {
        action: 'create',
        mappingId: mapping.id,
        externalGroupIdentifier: mapping.externalGroupIdentifier,
        roleId: mapping.roleId,
      },
    });

    return mapping;
  }

  public async listGroupMappings(context: TrustedTenantContext, providerId?: string) {
    return this.authzRepo.listGroupRoleMappings(context, providerId);
  }

  public async updateGroupMapping(
    context: TrustedTenantContext,
    mappingId: string,
    patch: {
      externalGroupIdentifier?: string | undefined;
      roleId?: string | undefined;
      priority?: number | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const existing = await this.authzRepo.findGroupRoleMappingById(context, mappingId);
    if (!existing) throw new NotFoundError('GroupRoleMapping', mappingId);

    if (patch.roleId) {
      const role = await this.authzRepo.findRoleById(context, patch.roleId);
      if (!role) throw new NotFoundError('Role', patch.roleId);
    }

    existing.update(patch);
    await this.authzRepo.updateGroupRoleMapping(context, existing);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'GROUP_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { action: 'update', mappingId, enabled: existing.enabled },
    });

    return existing;
  }

  public async deleteGroupMapping(context: TrustedTenantContext, mappingId: string) {
    const deleted = await this.authzRepo.deleteGroupRoleMapping(context, mappingId);
    if (!deleted) throw new NotFoundError('GroupRoleMapping', mappingId);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'GROUP_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { action: 'delete', mappingId },
    });
  }

  public async createAttributeMapping(
    context: TrustedTenantContext,
    input: {
      providerId: string;
      sourceAttribute: string;
      targetField: AllowedAttributeTargetField;
      required?: boolean | undefined;
      defaultValue?: string | null | undefined;
      transformation?: AttributeTransformation | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const mapping = AttributeMapping.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      providerId: input.providerId,
      sourceAttribute: input.sourceAttribute,
      targetField: input.targetField,
      required: input.required,
      defaultValue: input.defaultValue,
      transformation: input.transformation,
      enabled: input.enabled,
    });

    await this.authzRepo.createAttributeMapping(context, mapping);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ATTRIBUTE_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: {
        action: 'create',
        mappingId: mapping.id,
        providerId: mapping.providerId,
        targetField: mapping.targetField,
      },
    });

    return mapping;
  }

  public async listAttributeMappings(context: TrustedTenantContext, providerId?: string) {
    return this.authzRepo.listAttributeMappings(context, providerId);
  }

  public async updateAttributeMapping(
    context: TrustedTenantContext,
    mappingId: string,
    patch: {
      sourceAttribute?: string | undefined;
      targetField?: AllowedAttributeTargetField | undefined;
      required?: boolean | undefined;
      defaultValue?: string | null | undefined;
      transformation?: AttributeTransformation | undefined;
      enabled?: boolean | undefined;
    },
  ) {
    const existing = await this.authzRepo.findAttributeMappingById(context, mappingId);
    if (!existing) throw new NotFoundError('AttributeMapping', mappingId);

    existing.update(patch);
    await this.authzRepo.updateAttributeMapping(context, existing);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ATTRIBUTE_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { action: 'update', mappingId, version: existing.version },
    });

    return existing;
  }

  public async deleteAttributeMapping(context: TrustedTenantContext, mappingId: string) {
    const deleted = await this.authzRepo.deleteAttributeMapping(context, mappingId);
    if (!deleted) throw new NotFoundError('AttributeMapping', mappingId);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ATTRIBUTE_MAPPING_CHANGED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { action: 'delete', mappingId },
    });
  }
}
