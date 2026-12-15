import { InMemoryEphemeralStore } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { describe, expect, it } from 'vitest';
import { AttributeMapping, GroupRoleMapping } from '../../domain/entities/mapping.entity.js';
import {
  Role,
  type PermissionDefinition,
  type RoleAssignmentSource,
  type UserRoleAssignment,
} from '../../domain/entities/role.entity.js';
import type { AuthorizationRepositoryPort } from '../../domain/repositories/authorization.repository.js';
import { AttributeMapperService } from '../../domain/services/attribute-mapper.service.js';
import { EvaluateAuthorizationUseCase } from '../use-cases/evaluate-authorization.use-case.js';
import { ManageRolesUseCase } from '../use-cases/manage-roles.use-case.js';
import { ReconcileGroupRolesUseCase } from '../use-cases/reconcile-group-roles.use-case.js';

class InMemoryAuthzRepo implements AuthorizationRepositoryPort {
  public readonly perms: PermissionDefinition[] = [
    { id: 'p1', key: 'tenant.read', description: 'Read tenant', scope: 'TENANT' },
    { id: 'p2', key: 'identity.users.read', description: 'Read users', scope: 'TENANT' },
    { id: 'p3', key: 'identity.roles.assign', description: 'Assign roles', scope: 'TENANT' },
    {
      id: 'p4',
      key: 'identity.permissions.manage',
      description: 'Manage permissions',
      scope: 'TENANT',
    },
    { id: 'p5', key: 'tenant.create', description: 'Create tenant', scope: 'PLATFORM' },
  ];
  public readonly roles = new Map<string, { role: Role; permissions: string[] }>();
  public assignments: UserRoleAssignment[] = [];
  public groupMappings: GroupRoleMapping[] = [];
  public attrMappings: AttributeMapping[] = [];

  public async listPermissions() {
    return this.perms;
  }
  public async findPermissionsByKeys(keys: readonly string[]) {
    return this.perms.filter((p) => keys.includes(p.key));
  }
  public async listRoles() {
    return [...this.roles.values()];
  }
  public async findRoleById(_ctx: TrustedTenantContext, roleId: string) {
    return this.roles.get(roleId) ?? null;
  }
  public async findRoleBySlug(_ctx: TrustedTenantContext, slug: string) {
    for (const r of this.roles.values()) {
      if (r.role.slug === slug) return r;
    }
    return null;
  }
  public async createRole(
    _ctx: TrustedTenantContext,
    role: Role,
    permissionIds: readonly string[],
  ) {
    const keys = this.perms.filter((p) => permissionIds.includes(p.id)).map((p) => p.key);
    this.roles.set(role.id, { role, permissions: keys });
  }
  public async updateRole(
    _ctx: TrustedTenantContext,
    role: Role,
    permissionIds?: readonly string[],
  ) {
    const cur = this.roles.get(role.id);
    if (!cur) return;
    const keys = permissionIds
      ? this.perms.filter((p) => permissionIds.includes(p.id)).map((p) => p.key)
      : cur.permissions;
    this.roles.set(role.id, { role, permissions: keys });
  }
  public async deleteRole(_ctx: TrustedTenantContext, roleId: string) {
    return this.roles.delete(roleId);
  }
  public async listUserRoles(ctx: TrustedTenantContext, userId: string) {
    return this.assignments.filter((a) => a.tenantId === ctx.tenantId && a.userId === userId);
  }
  public async getEffectiveAccess(ctx: TrustedTenantContext, userId: string) {
    const userAssigns = await this.listUserRoles(ctx, userId);
    const roles: string[] = [];
    const permSet = new Set<string>();
    for (const a of userAssigns) {
      roles.push(a.roleSlug);
      const r = this.roles.get(a.roleId);
      if (r) {
        for (const p of r.permissions) permSet.add(p);
      }
    }
    return { roles, permissions: [...permSet] };
  }
  public async assignUserRole(params: {
    context: TrustedTenantContext;
    id: string;
    userId: string;
    roleId: string;
    assignmentSource: RoleAssignmentSource;
    sourceMappingId?: string | null | undefined;
    assignedBy?: string | null | undefined;
  }) {
    const exists = this.assignments.some(
      (a) =>
        a.userId === params.userId &&
        a.roleId === params.roleId &&
        a.assignmentSource === params.assignmentSource,
    );
    if (exists) return;
    const roleItem = this.roles.get(params.roleId);
    if (!roleItem) return;
    this.assignments.push({
      id: params.id,
      tenantId: params.context.tenantId,
      userId: params.userId,
      roleId: params.roleId,
      roleSlug: roleItem.role.slug,
      roleName: roleItem.role.name,
      assignmentSource: params.assignmentSource,
      sourceMappingId: params.sourceMappingId ?? null,
      assignedBy: params.assignedBy ?? null,
      createdAt: new Date(),
    });
  }
  public async removeUserRole(params: {
    context: TrustedTenantContext;
    userId: string;
    roleId: string;
    assignmentSource?: RoleAssignmentSource | undefined;
  }) {
    const before = this.assignments.length;
    this.assignments = this.assignments.filter(
      (a) =>
        !(
          a.userId === params.userId &&
          a.roleId === params.roleId &&
          (!params.assignmentSource || a.assignmentSource === params.assignmentSource)
        ),
    );
    return this.assignments.length < before;
  }
  public async replaceMappedUserRoles(params: {
    context: TrustedTenantContext;
    userId: string;
    assignmentSource: 'JIT_GROUP_MAPPING' | 'SCIM_GROUP_MAPPING';
    desiredAssignments: ReadonlyArray<{ id: string; roleId: string; sourceMappingId: string }>;
  }) {
    this.assignments = this.assignments.filter(
      (a) => !(a.userId === params.userId && a.assignmentSource === params.assignmentSource),
    );
    for (const d of params.desiredAssignments) {
      await this.assignUserRole({
        context: params.context,
        id: d.id,
        userId: params.userId,
        roleId: d.roleId,
        assignmentSource: params.assignmentSource,
        sourceMappingId: d.sourceMappingId,
      });
    }
  }
  public async createGroupRoleMapping(_ctx: TrustedTenantContext, m: GroupRoleMapping) {
    this.groupMappings.push(m);
  }
  public async findGroupRoleMappingById(_ctx: TrustedTenantContext, id: string) {
    return this.groupMappings.find((m) => m.id === id) ?? null;
  }
  public async listGroupRoleMappings(ctx: TrustedTenantContext) {
    return this.groupMappings.filter((m) => m.tenantId === ctx.tenantId);
  }
  public async updateGroupRoleMapping() {}
  public async deleteGroupRoleMapping() {
    return true;
  }
  public async createAttributeMapping(_ctx: TrustedTenantContext, m: AttributeMapping) {
    this.attrMappings.push(m);
  }
  public async findAttributeMappingById(_ctx: TrustedTenantContext, id: string) {
    return this.attrMappings.find((m) => m.id === id) ?? null;
  }
  public async listAttributeMappings(ctx: TrustedTenantContext) {
    return this.attrMappings.filter((m) => m.tenantId === ctx.tenantId);
  }
  public async updateAttributeMapping() {}
  public async deleteAttributeMapping() {
    return true;
  }
}

describe('RBAC Privilege Escalation, Group Mapping & Attribute Mapping', () => {
  const tenantId = '11111111-1111-4111-8111-111111111111';
  const userId = '22222222-2222-4222-8222-222222222222';
  const ctx = TrustedTenantContext.createTrusted({
    tenantId,
    source: 'platform_admin',
    correlationId: 'corr-1',
  });

  it('prevents privilege escalation and protects system roles', async () => {
    const repo = new InMemoryAuthzRepo();
    const orgAdminRole = Role.rehydrate('r-org', {
      tenantId: null,
      slug: 'organization-admin',
      name: 'Organization Admin',
      description: '',
      scope: 'TENANT',
      isSystem: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    const platformRole = Role.rehydrate('r-plat', {
      tenantId: null,
      slug: 'platform-super-admin',
      name: 'Platform Super Admin',
      description: '',
      scope: 'PLATFORM',
      isSystem: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    repo.roles.set('r-org', {
      role: orgAdminRole,
      permissions: ['tenant.read', 'identity.users.read', 'identity.permissions.manage'],
    });
    repo.roles.set('r-plat', { role: platformRole, permissions: ['tenant.create'] });

    const evaluator = new EvaluateAuthorizationUseCase(repo, new InMemoryEphemeralStore());
    const manageRoles = new ManageRolesUseCase(repo, evaluator, { async record() {} });

    const limitedActor = new Set(['tenant.read', 'identity.roles.assign']);

    // Cannot assign a role whose permissions exceed actor's permissions
    await expect(manageRoles.assignRoleToUser(ctx, limitedActor, userId, 'r-org')).rejects.toThrow(
      /Privilege escalation denied/,
    );

    // Cannot assign a PLATFORM role in tenant scope even with '*'
    await expect(
      manageRoles.assignRoleToUser(ctx, new Set(['*']), userId, 'r-plat'),
    ).rejects.toThrow(/cannot assign platform role/);

    // Cannot modify or delete system role
    await expect(manageRoles.deleteCustomRole(ctx, 'r-org')).rejects.toThrow(
      /cannot be modified or deleted/,
    );
  });

  it('reconciles group-mapped roles without removing manual roles or wiping on missing claims', async () => {
    const repo = new InMemoryAuthzRepo();
    const secRole = Role.rehydrate('r-sec', {
      tenantId: null,
      slug: 'security-admin',
      name: 'Security Admin',
      description: '',
      scope: 'TENANT',
      isSystem: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    const userRole = Role.rehydrate('r-user', {
      tenantId: null,
      slug: 'regular-user',
      name: 'Regular User',
      description: '',
      scope: 'TENANT',
      isSystem: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    repo.roles.set('r-sec', { role: secRole, permissions: ['identity.users.read'] });
    repo.roles.set('r-user', { role: userRole, permissions: ['tenant.read'] });

    // Assign manual role first
    await repo.assignUserRole({
      context: ctx,
      id: 'assign-manual',
      userId,
      roleId: 'r-user',
      assignmentSource: 'MANUAL',
    });

    await repo.createGroupRoleMapping(
      ctx,
      GroupRoleMapping.create({
        id: 'map-1',
        tenantId,
        externalGroupIdentifier: 'Security-Team',
        roleId: 'r-sec',
      }),
    );

    const evaluator = new EvaluateAuthorizationUseCase(repo, new InMemoryEphemeralStore());
    const reconcile = new ReconcileGroupRolesUseCase(repo, evaluator);

    // Sync with Security-Team -> adds JIT_GROUP_MAPPING r-sec
    await reconcile.reconcileUserRolesFromGroups({
      tenantId,
      userId,
      externalGroupIdentifiers: ['Security-Team'],
      assignmentSource: 'JIT_GROUP_MAPPING',
      correlationId: 'corr-2',
    });
    expect((await evaluator.getEffectiveAccess(tenantId, userId)).roles).toEqual([
      'regular-user',
      'security-admin',
    ]);

    // Missing/undefined group claim must NOT wipe existing mapped roles
    await reconcile.reconcileUserRolesFromGroups({
      tenantId,
      userId,
      externalGroupIdentifiers: undefined,
      assignmentSource: 'JIT_GROUP_MAPPING',
      correlationId: 'corr-3',
    });
    expect((await evaluator.getEffectiveAccess(tenantId, userId)).roles).toContain(
      'security-admin',
    );

    // Explicit empty group list removes r-sec (JIT_GROUP_MAPPING) but preserves MANUAL regular-user!
    await reconcile.reconcileUserRolesFromGroups({
      tenantId,
      userId,
      externalGroupIdentifiers: [],
      assignmentSource: 'JIT_GROUP_MAPPING',
      correlationId: 'corr-4',
    });
    expect((await evaluator.getEffectiveAccess(tenantId, userId)).roles).toEqual(['regular-user']);
  });

  it('applies attribute mappings safely with transforms and defaults', () => {
    const mapper = new AttributeMapperService();
    const mapped = mapper.applyMappings({ dept: '  Platform Security  ', empNo: 'E-101' }, [
      AttributeMapping.create({
        id: 'am-1',
        tenantId,
        providerId: 'prov-1',
        sourceAttribute: 'dept',
        targetField: 'department',
        transformation: 'trim',
      }),
      AttributeMapping.create({
        id: 'am-2',
        tenantId,
        providerId: 'prov-1',
        sourceAttribute: 'orgMissing',
        targetField: 'organization',
        defaultValue: 'Acme Corp',
        transformation: 'uppercase',
      }),
    ]);

    expect(mapped.department).toBe('Platform Security');
    expect(mapped.organization).toBe('ACME CORP');
  });
});
