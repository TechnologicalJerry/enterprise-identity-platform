import { generateUuid } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthorizationRepositoryPort } from '../../domain/repositories/authorization.repository.js';
import {
  AttributeMapperService,
  type MappedIdentityAttributes,
} from '../../domain/services/attribute-mapper.service.js';
import type { EvaluateAuthorizationUseCase } from './evaluate-authorization.use-case.js';

export class ReconcileGroupRolesUseCase {
  private readonly attributeMapper = new AttributeMapperService();

  public constructor(
    private readonly authzRepo: AuthorizationRepositoryPort,
    private readonly evaluator: EvaluateAuthorizationUseCase,
  ) {}

  public async mapExternalAttributes(params: {
    tenantId: string;
    providerId: string;
    rawAttributes: Record<string, unknown>;
    correlationId: string;
  }): Promise<MappedIdentityAttributes> {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: params.tenantId,
      source: 'auth_token',
      correlationId: params.correlationId,
    });
    const mappings = await this.authzRepo.listAttributeMappings(ctx, params.providerId);
    if (mappings.length === 0) {
      return {};
    }
    return this.attributeMapper.applyMappings(params.rawAttributes, mappings);
  }

  public async reconcileUserRolesFromGroups(params: {
    tenantId: string;
    userId: string;
    providerId?: string | undefined;
    externalGroupIdentifiers?: readonly string[] | undefined;
    internalGroupIds?: readonly string[] | undefined;
    assignmentSource: 'JIT_GROUP_MAPPING' | 'SCIM_GROUP_MAPPING';
    assignDefaultRegularUserIfNew?: boolean | undefined;
    correlationId: string;
  }): Promise<void> {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: params.tenantId,
      source: 'auth_token',
      correlationId: params.correlationId,
      actorId: params.userId,
    });

    if (params.assignDefaultRegularUserIfNew) {
      const defaultRole = await this.authzRepo.findRoleBySlug(ctx, 'regular-user');
      if (defaultRole) {
        await this.authzRepo.assignUserRole({
          context: ctx,
          id: generateUuid(),
          userId: params.userId,
          roleId: defaultRole.role.id,
          assignmentSource: 'JIT_DEFAULT',
        });
      }
    }

    // Do NOT treat missing/undefined group claims as authoritative removal
    if (params.externalGroupIdentifiers === undefined && params.internalGroupIds === undefined) {
      await this.evaluator.invalidateUserCache(params.tenantId, params.userId);
      return;
    }

    const allMappings = await this.authzRepo.listGroupRoleMappings(ctx, params.providerId);
    const activeMappings = allMappings
      .filter((m) => m.enabled)
      .sort((a, b) => a.priority - b.priority);

    const extSet = new Set(
      (params.externalGroupIdentifiers ?? []).map((g) => g.trim().toLowerCase()),
    );
    const groupIdSet = new Set(params.internalGroupIds ?? []);

    const desiredByRoleId = new Map<
      string,
      { id: string; roleId: string; sourceMappingId: string }
    >();

    for (const mapping of activeMappings) {
      const matchesExternal = extSet.has(mapping.externalGroupIdentifier.toLowerCase());
      const matchesGroupId = mapping.groupId ? groupIdSet.has(mapping.groupId) : false;

      if (matchesExternal || matchesGroupId) {
        if (!desiredByRoleId.has(mapping.roleId)) {
          desiredByRoleId.set(mapping.roleId, {
            id: generateUuid(),
            roleId: mapping.roleId,
            sourceMappingId: mapping.id,
          });
        }
      }
    }

    await this.authzRepo.replaceMappedUserRoles({
      context: ctx,
      userId: params.userId,
      assignmentSource: params.assignmentSource,
      desiredAssignments: [...desiredByRoleId.values()],
    });

    await this.evaluator.invalidateUserCache(params.tenantId, params.userId);
  }
}
