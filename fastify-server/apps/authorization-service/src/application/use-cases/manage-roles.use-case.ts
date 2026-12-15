import { generateUuid } from '@eip/security';
import { ConflictError, NotFoundError, ValidationError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { Role } from '../../domain/entities/role.entity.js';
import type {
  AuthorizationRepositoryPort,
  RoleWithPermissions,
} from '../../domain/repositories/authorization.repository.js';
import { PrivilegeGuardService } from '../../domain/services/privilege-guard.service.js';
import type { AuthzAuditWriterPort } from '../interfaces/authz-audit.port.js';
import type { EvaluateAuthorizationUseCase } from './evaluate-authorization.use-case.js';

export interface RoleDto {
  readonly id: string;
  readonly tenantId: string | null;
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly scope: 'PLATFORM' | 'TENANT';
  readonly isSystem: boolean;
  readonly permissions: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

function toRoleDto(item: RoleWithPermissions): RoleDto {
  return {
    id: item.role.id,
    tenantId: item.role.tenantId,
    slug: item.role.slug,
    name: item.role.name,
    description: item.role.description,
    scope: item.role.scope,
    isSystem: item.role.isSystem,
    permissions: item.permissions,
    createdAt: item.role.createdAt.toISOString(),
    updatedAt: item.role.updatedAt.toISOString(),
  };
}

export class ManageRolesUseCase {
  private readonly privilegeGuard = new PrivilegeGuardService();

  public constructor(
    private readonly authzRepo: AuthorizationRepositoryPort,
    private readonly evaluator: EvaluateAuthorizationUseCase,
    private readonly auditWriter: AuthzAuditWriterPort,
  ) {}

  public async listPermissions() {
    return this.authzRepo.listPermissions();
  }

  public async listRoles(context: TrustedTenantContext): Promise<RoleDto[]> {
    const items = await this.authzRepo.listRoles(context);
    return items.map(toRoleDto);
  }

  public async getRole(context: TrustedTenantContext, roleId: string): Promise<RoleDto> {
    const item = await this.authzRepo.findRoleById(context, roleId);
    if (!item) {
      throw new NotFoundError('Role', roleId);
    }
    return toRoleDto(item);
  }

  public async createCustomRole(
    context: TrustedTenantContext,
    actorPermissions: ReadonlySet<string>,
    input: { slug: string; name: string; description?: string | undefined; permissions: string[] },
  ): Promise<RoleDto> {
    this.privilegeGuard.assertCanGrantPermissions(actorPermissions, input.permissions);

    const existing = await this.authzRepo.findRoleBySlug(context, input.slug.trim().toLowerCase());
    if (existing) {
      throw new ConflictError(`Role with slug '${input.slug}' already exists`);
    }

    const permDefs = await this.authzRepo.findPermissionsByKeys(input.permissions);
    if (permDefs.length !== new Set(input.permissions).size) {
      throw new ValidationError('One or more requested permissions do not exist');
    }

    if (permDefs.some((p) => p.scope === 'PLATFORM') && !actorPermissions.has('*')) {
      throw new ValidationError('Custom tenant roles cannot include PLATFORM-scoped permissions');
    }

    const role = Role.createCustom({
      id: generateUuid(),
      tenantId: context.tenantId,
      slug: input.slug,
      name: input.name,
      description: input.description,
    });

    await this.authzRepo.createRole(
      context,
      role,
      permDefs.map((p) => p.id),
    );

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ROLE_CREATED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { roleId: role.id, slug: role.slug, permissions: input.permissions },
    });

    return toRoleDto({ role, permissions: permDefs.map((p) => p.key) });
  }

  public async updateCustomRole(
    context: TrustedTenantContext,
    roleId: string,
    actorPermissions: ReadonlySet<string>,
    input: {
      name?: string | undefined;
      description?: string | undefined;
      permissions?: string[] | undefined;
    },
  ): Promise<RoleDto> {
    const existing = await this.authzRepo.findRoleById(context, roleId);
    if (!existing) {
      throw new NotFoundError('Role', roleId);
    }
    existing.role.assertMutable();

    let permissionIds: string[] | undefined;
    let nextPermKeys = existing.permissions;
    if (input.permissions !== undefined) {
      this.privilegeGuard.assertCanGrantPermissions(actorPermissions, input.permissions);
      const permDefs = await this.authzRepo.findPermissionsByKeys(input.permissions);
      if (permDefs.length !== new Set(input.permissions).size) {
        throw new ValidationError('One or more requested permissions do not exist');
      }
      if (permDefs.some((p) => p.scope === 'PLATFORM') && !actorPermissions.has('*')) {
        throw new ValidationError('Custom tenant roles cannot include PLATFORM-scoped permissions');
      }
      permissionIds = permDefs.map((p) => p.id);
      nextPermKeys = permDefs.map((p) => p.key);
    }

    existing.role.update({ name: input.name, description: input.description });
    await this.authzRepo.updateRole(context, existing.role, permissionIds);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ROLE_UPDATED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { roleId, permissions: nextPermKeys },
    });

    return toRoleDto({ role: existing.role, permissions: nextPermKeys });
  }

  public async deleteCustomRole(context: TrustedTenantContext, roleId: string): Promise<void> {
    const existing = await this.authzRepo.findRoleById(context, roleId);
    if (!existing) {
      throw new NotFoundError('Role', roleId);
    }
    existing.role.assertMutable();

    await this.authzRepo.deleteRole(context, roleId);
    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ROLE_DELETED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { roleId, slug: existing.role.slug },
    });
  }

  public async assignRoleToUser(
    context: TrustedTenantContext,
    actorPermissions: ReadonlySet<string>,
    userId: string,
    roleId: string,
  ): Promise<void> {
    const roleItem = await this.authzRepo.findRoleById(context, roleId);
    if (!roleItem) {
      throw new NotFoundError('Role', roleId);
    }

    this.privilegeGuard.assertCanAssignRole({
      actorPermissions,
      role: roleItem.role,
      rolePermissionKeys: roleItem.permissions,
      isTenantScopedOperation: true,
    });

    await this.authzRepo.assignUserRole({
      context,
      id: generateUuid(),
      userId,
      roleId,
      assignmentSource: 'MANUAL',
      assignedBy: context.actorId ?? null,
    });

    await this.evaluator.invalidateUserCache(context.tenantId, userId);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ROLE_ASSIGNED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { targetUserId: userId, roleId, roleSlug: roleItem.role.slug, source: 'MANUAL' },
    });
  }

  public async removeRoleFromUser(
    context: TrustedTenantContext,
    actorPermissions: ReadonlySet<string>,
    userId: string,
    roleId: string,
  ): Promise<void> {
    const roleItem = await this.authzRepo.findRoleById(context, roleId);
    if (!roleItem) {
      throw new NotFoundError('Role', roleId);
    }

    this.privilegeGuard.assertCanAssignRole({
      actorPermissions,
      role: roleItem.role,
      rolePermissionKeys: roleItem.permissions,
      isTenantScopedOperation: true,
    });

    const removed = await this.authzRepo.removeUserRole({
      context,
      userId,
      roleId,
      assignmentSource: 'MANUAL',
    });
    if (!removed) {
      throw new NotFoundError('UserRoleAssignment', `${userId}:${roleId}`);
    }

    await this.evaluator.invalidateUserCache(context.tenantId, userId);

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'ROLE_REMOVED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { targetUserId: userId, roleId, roleSlug: roleItem.role.slug },
    });
  }

  public async listUserRoles(context: TrustedTenantContext, userId: string) {
    return this.authzRepo.listUserRoles(context, userId);
  }
}
