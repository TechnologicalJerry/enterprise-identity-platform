import { and, asc, eq, inArray, isNull, or } from 'drizzle-orm';
import {
  attributeMappings as attrMappingsTable,
  groupRoleMappings as groupMappingsTable,
  permissions as permissionsTable,
  rolePermissions as rolePermissionsTable,
  roles as rolesTable,
  userRoles as userRolesTable,
  type AttributeMappingRow,
  type GroupRoleMappingRow,
  type RoleRow,
  type TenantDatabaseContext,
} from '@eip/database';
import { generateUuid } from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  AttributeMapping,
  GroupRoleMapping,
  type AllowedAttributeTargetField,
  type AttributeTransformation,
} from '../../domain/entities/mapping.entity.js';
import {
  Role,
  type PermissionDefinition,
  type RoleAssignmentSource,
  type RoleScope,
  type UserRoleAssignment,
} from '../../domain/entities/role.entity.js';
import type {
  AuthorizationRepositoryPort,
  RoleWithPermissions,
} from '../../domain/repositories/authorization.repository.js';

function mapRoleRow(row: RoleRow): Role {
  return Role.rehydrate(row.id, {
    tenantId: row.tenantId,
    slug: row.slug,
    name: row.name,
    description: row.description,
    scope: row.scope as RoleScope,
    isSystem: row.isSystem,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

function mapGroupMappingRow(row: GroupRoleMappingRow): GroupRoleMapping {
  return GroupRoleMapping.rehydrate(row.id, {
    tenantId: row.tenantId,
    providerId: row.providerId,
    externalGroupIdentifier: row.externalGroupIdentifier,
    groupId: row.groupId,
    roleId: row.roleId,
    priority: row.priority,
    enabled: row.enabled,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

function mapAttrMappingRow(row: AttributeMappingRow): AttributeMapping {
  return AttributeMapping.rehydrate(row.id, {
    tenantId: row.tenantId,
    providerId: row.providerId,
    sourceAttribute: row.sourceAttribute,
    targetField: row.targetField as AllowedAttributeTargetField,
    required: row.required,
    defaultValue: row.defaultValue,
    transformation: row.transformation as AttributeTransformation,
    version: row.version,
    enabled: row.enabled,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

export class DrizzleAuthorizationRepository implements AuthorizationRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async listPermissions(): Promise<PermissionDefinition[]> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx.select().from(permissionsTable).orderBy(asc(permissionsTable.key));
      return rows.map((r) => ({
        id: r.id,
        key: r.key,
        description: r.description,
        scope: r.scope as RoleScope,
      }));
    });
  }

  public async findPermissionsByKeys(keys: readonly string[]): Promise<PermissionDefinition[]> {
    if (keys.length === 0) return [];
    const unique = [...new Set(keys)];
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx
        .select()
        .from(permissionsTable)
        .where(inArray(permissionsTable.key, unique));
      return rows.map((r) => ({
        id: r.id,
        key: r.key,
        description: r.description,
        scope: r.scope as RoleScope,
      }));
    });
  }

  public async listRoles(context: TrustedTenantContext): Promise<RoleWithPermissions[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const roleRows = await tx
        .select()
        .from(rolesTable)
        .where(or(isNull(rolesTable.tenantId), eq(rolesTable.tenantId, context.tenantId)))
        .orderBy(asc(rolesTable.slug));

      if (roleRows.length === 0) return [];
      const roleIds = roleRows.map((r) => r.id);

      const rpRows = await tx
        .select({
          roleId: rolePermissionsTable.roleId,
          permKey: permissionsTable.key,
        })
        .from(rolePermissionsTable)
        .innerJoin(permissionsTable, eq(rolePermissionsTable.permissionId, permissionsTable.id))
        .where(inArray(rolePermissionsTable.roleId, roleIds));

      const permsByRole = new Map<string, string[]>();
      for (const rp of rpRows) {
        const list = permsByRole.get(rp.roleId) ?? [];
        list.push(rp.permKey);
        permsByRole.set(rp.roleId, list);
      }

      return roleRows.map((r) => ({
        role: mapRoleRow(r),
        permissions: permsByRole.get(r.id) ?? [],
      }));
    });
  }

  public async findRoleById(
    context: TrustedTenantContext,
    roleId: string,
  ): Promise<RoleWithPermissions | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(rolesTable)
        .where(
          and(
            eq(rolesTable.id, roleId),
            or(isNull(rolesTable.tenantId), eq(rolesTable.tenantId, context.tenantId)),
          ),
        )
        .limit(1);
      const row = rows[0];
      if (!row) return null;

      const rpRows = await tx
        .select({ permKey: permissionsTable.key })
        .from(rolePermissionsTable)
        .innerJoin(permissionsTable, eq(rolePermissionsTable.permissionId, permissionsTable.id))
        .where(eq(rolePermissionsTable.roleId, row.id));

      return {
        role: mapRoleRow(row),
        permissions: rpRows.map((p) => p.permKey),
      };
    });
  }

  public async findRoleBySlug(
    context: TrustedTenantContext,
    slug: string,
  ): Promise<RoleWithPermissions | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(rolesTable)
        .where(
          and(
            eq(rolesTable.slug, slug),
            or(isNull(rolesTable.tenantId), eq(rolesTable.tenantId, context.tenantId)),
          ),
        )
        .limit(1);
      const row = rows[0];
      if (!row) return null;

      const rpRows = await tx
        .select({ permKey: permissionsTable.key })
        .from(rolePermissionsTable)
        .innerJoin(permissionsTable, eq(rolePermissionsTable.permissionId, permissionsTable.id))
        .where(eq(rolePermissionsTable.roleId, row.id));

      return {
        role: mapRoleRow(row),
        permissions: rpRows.map((p) => p.permKey),
      };
    });
  }

  public async createRole(
    context: TrustedTenantContext,
    role: Role,
    permissionIds: readonly string[],
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(rolesTable).values({
        id: role.id,
        tenantId: role.tenantId,
        slug: role.slug,
        name: role.name,
        description: role.description,
        scope: role.scope,
        isSystem: role.isSystem,
        createdAt: role.createdAt,
        updatedAt: role.updatedAt,
      });

      if (permissionIds.length > 0) {
        await tx.insert(rolePermissionsTable).values(
          permissionIds.map((permissionId) => ({
            id: generateUuid(),
            roleId: role.id,
            permissionId,
          })),
        );
      }
    });
  }

  public async updateRole(
    context: TrustedTenantContext,
    role: Role,
    permissionIds?: readonly string[],
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(rolesTable)
        .set({
          name: role.name,
          description: role.description,
          updatedAt: role.updatedAt,
        })
        .where(
          and(
            eq(rolesTable.id, role.id),
            eq(rolesTable.tenantId, context.tenantId),
            eq(rolesTable.isSystem, false),
          ),
        );

      if (permissionIds !== undefined) {
        await tx.delete(rolePermissionsTable).where(eq(rolePermissionsTable.roleId, role.id));
        if (permissionIds.length > 0) {
          await tx.insert(rolePermissionsTable).values(
            permissionIds.map((permissionId) => ({
              id: generateUuid(),
              roleId: role.id,
              permissionId,
            })),
          );
        }
      }
    });
  }

  public async deleteRole(context: TrustedTenantContext, roleId: string): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(rolesTable)
        .where(
          and(
            eq(rolesTable.id, roleId),
            eq(rolesTable.tenantId, context.tenantId),
            eq(rolesTable.isSystem, false),
          ),
        )
        .returning({ id: rolesTable.id });
      return deleted.length > 0;
    });
  }

  public async listUserRoles(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<UserRoleAssignment[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select({
          id: userRolesTable.id,
          tenantId: userRolesTable.tenantId,
          userId: userRolesTable.userId,
          roleId: userRolesTable.roleId,
          roleSlug: rolesTable.slug,
          roleName: rolesTable.name,
          assignmentSource: userRolesTable.assignmentSource,
          sourceMappingId: userRolesTable.sourceMappingId,
          assignedBy: userRolesTable.assignedBy,
          createdAt: userRolesTable.createdAt,
        })
        .from(userRolesTable)
        .innerJoin(rolesTable, eq(userRolesTable.roleId, rolesTable.id))
        .where(
          and(eq(userRolesTable.tenantId, context.tenantId), eq(userRolesTable.userId, userId)),
        );

      return rows.map((r) => ({
        ...r,
        assignmentSource: r.assignmentSource as RoleAssignmentSource,
      }));
    });
  }

  public async getEffectiveAccess(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<{ roles: string[]; permissions: string[] }> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select({
          roleSlug: rolesTable.slug,
          permKey: permissionsTable.key,
        })
        .from(userRolesTable)
        .innerJoin(rolesTable, eq(userRolesTable.roleId, rolesTable.id))
        .leftJoin(rolePermissionsTable, eq(rolesTable.id, rolePermissionsTable.roleId))
        .leftJoin(permissionsTable, eq(rolePermissionsTable.permissionId, permissionsTable.id))
        .where(
          and(eq(userRolesTable.tenantId, context.tenantId), eq(userRolesTable.userId, userId)),
        );

      const roleSet = new Set<string>();
      const permSet = new Set<string>();
      for (const row of rows) {
        roleSet.add(row.roleSlug);
        if (row.permKey) permSet.add(row.permKey);
      }
      return {
        roles: [...roleSet],
        permissions: [...permSet],
      };
    });
  }

  public async assignUserRole(params: {
    context: TrustedTenantContext;
    id: string;
    userId: string;
    roleId: string;
    assignmentSource: RoleAssignmentSource;
    sourceMappingId?: string | null | undefined;
    assignedBy?: string | null | undefined;
  }): Promise<void> {
    await this.dbContext.withTenant(params.context, async (tx) => {
      await tx
        .insert(userRolesTable)
        .values({
          id: params.id,
          tenantId: params.context.tenantId,
          userId: params.userId,
          roleId: params.roleId,
          assignmentSource: params.assignmentSource,
          sourceMappingId: params.sourceMappingId ?? null,
          assignedBy: params.assignedBy ?? null,
        })
        .onConflictDoNothing();
    });
  }

  public async removeUserRole(params: {
    context: TrustedTenantContext;
    userId: string;
    roleId: string;
    assignmentSource?: RoleAssignmentSource | undefined;
  }): Promise<boolean> {
    return this.dbContext.withTenant(params.context, async (tx) => {
      const condition = params.assignmentSource
        ? and(
            eq(userRolesTable.tenantId, params.context.tenantId),
            eq(userRolesTable.userId, params.userId),
            eq(userRolesTable.roleId, params.roleId),
            eq(userRolesTable.assignmentSource, params.assignmentSource),
          )
        : and(
            eq(userRolesTable.tenantId, params.context.tenantId),
            eq(userRolesTable.userId, params.userId),
            eq(userRolesTable.roleId, params.roleId),
          );

      const deleted = await tx
        .delete(userRolesTable)
        .where(condition)
        .returning({ id: userRolesTable.id });
      return deleted.length > 0;
    });
  }

  public async replaceMappedUserRoles(params: {
    context: TrustedTenantContext;
    userId: string;
    assignmentSource: 'JIT_GROUP_MAPPING' | 'SCIM_GROUP_MAPPING';
    desiredAssignments: ReadonlyArray<{ id: string; roleId: string; sourceMappingId: string }>;
  }): Promise<void> {
    await this.dbContext.withTenant(params.context, async (tx) => {
      // Delete ONLY roles originating from this specific automated mapping source; preserve MANUAL & JIT_DEFAULT
      await tx
        .delete(userRolesTable)
        .where(
          and(
            eq(userRolesTable.tenantId, params.context.tenantId),
            eq(userRolesTable.userId, params.userId),
            eq(userRolesTable.assignmentSource, params.assignmentSource),
          ),
        );

      if (params.desiredAssignments.length > 0) {
        await tx
          .insert(userRolesTable)
          .values(
            params.desiredAssignments.map((a) => ({
              id: a.id,
              tenantId: params.context.tenantId,
              userId: params.userId,
              roleId: a.roleId,
              assignmentSource: params.assignmentSource,
              sourceMappingId: a.sourceMappingId,
              assignedBy: null,
            })),
          )
          .onConflictDoNothing();
      }
    });
  }

  public async createGroupRoleMapping(
    context: TrustedTenantContext,
    mapping: GroupRoleMapping,
  ): Promise<void> {
    context.assertMatchesTenant(mapping.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(groupMappingsTable).values({
        id: mapping.id,
        tenantId: mapping.tenantId,
        providerId: mapping.providerId,
        externalGroupIdentifier: mapping.externalGroupIdentifier,
        groupId: mapping.groupId,
        roleId: mapping.roleId,
        priority: mapping.priority,
        enabled: mapping.enabled,
        createdAt: mapping.createdAt,
        updatedAt: mapping.updatedAt,
      });
    });
  }

  public async findGroupRoleMappingById(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<GroupRoleMapping | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(groupMappingsTable)
        .where(
          and(
            eq(groupMappingsTable.id, mappingId),
            eq(groupMappingsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapGroupMappingRow(row) : null;
    });
  }

  public async listGroupRoleMappings(
    context: TrustedTenantContext,
    providerId?: string,
  ): Promise<GroupRoleMapping[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const condition = providerId
        ? and(
            eq(groupMappingsTable.tenantId, context.tenantId),
            or(
              eq(groupMappingsTable.providerId, providerId),
              isNull(groupMappingsTable.providerId),
            ),
          )
        : eq(groupMappingsTable.tenantId, context.tenantId);

      const rows = await tx
        .select()
        .from(groupMappingsTable)
        .where(condition)
        .orderBy(asc(groupMappingsTable.priority));
      return rows.map(mapGroupMappingRow);
    });
  }

  public async updateGroupRoleMapping(
    context: TrustedTenantContext,
    mapping: GroupRoleMapping,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(groupMappingsTable)
        .set({
          externalGroupIdentifier: mapping.externalGroupIdentifier,
          roleId: mapping.roleId,
          priority: mapping.priority,
          enabled: mapping.enabled,
          updatedAt: mapping.updatedAt,
        })
        .where(
          and(
            eq(groupMappingsTable.id, mapping.id),
            eq(groupMappingsTable.tenantId, context.tenantId),
          ),
        );
    });
  }

  public async deleteGroupRoleMapping(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(groupMappingsTable)
        .where(
          and(
            eq(groupMappingsTable.id, mappingId),
            eq(groupMappingsTable.tenantId, context.tenantId),
          ),
        )
        .returning({ id: groupMappingsTable.id });
      return deleted.length > 0;
    });
  }

  public async createAttributeMapping(
    context: TrustedTenantContext,
    mapping: AttributeMapping,
  ): Promise<void> {
    context.assertMatchesTenant(mapping.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(attrMappingsTable).values({
        id: mapping.id,
        tenantId: mapping.tenantId,
        providerId: mapping.providerId,
        sourceAttribute: mapping.sourceAttribute,
        targetField: mapping.targetField,
        required: mapping.required,
        defaultValue: mapping.defaultValue,
        transformation: mapping.transformation,
        version: mapping.version,
        enabled: mapping.enabled,
        createdAt: mapping.createdAt,
        updatedAt: mapping.updatedAt,
      });
    });
  }

  public async findAttributeMappingById(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<AttributeMapping | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(attrMappingsTable)
        .where(
          and(
            eq(attrMappingsTable.id, mappingId),
            eq(attrMappingsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapAttrMappingRow(row) : null;
    });
  }

  public async listAttributeMappings(
    context: TrustedTenantContext,
    providerId?: string,
  ): Promise<AttributeMapping[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const condition = providerId
        ? and(
            eq(attrMappingsTable.tenantId, context.tenantId),
            eq(attrMappingsTable.providerId, providerId),
          )
        : eq(attrMappingsTable.tenantId, context.tenantId);

      const rows = await tx.select().from(attrMappingsTable).where(condition);
      return rows.map(mapAttrMappingRow);
    });
  }

  public async updateAttributeMapping(
    context: TrustedTenantContext,
    mapping: AttributeMapping,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(attrMappingsTable)
        .set({
          sourceAttribute: mapping.sourceAttribute,
          targetField: mapping.targetField,
          required: mapping.required,
          defaultValue: mapping.defaultValue,
          transformation: mapping.transformation,
          version: mapping.version,
          enabled: mapping.enabled,
          updatedAt: mapping.updatedAt,
        })
        .where(
          and(
            eq(attrMappingsTable.id, mapping.id),
            eq(attrMappingsTable.tenantId, context.tenantId),
          ),
        );
    });
  }

  public async deleteAttributeMapping(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(attrMappingsTable)
        .where(
          and(
            eq(attrMappingsTable.id, mappingId),
            eq(attrMappingsTable.tenantId, context.tenantId),
          ),
        )
        .returning({ id: attrMappingsTable.id });
      return deleted.length > 0;
    });
  }
}
