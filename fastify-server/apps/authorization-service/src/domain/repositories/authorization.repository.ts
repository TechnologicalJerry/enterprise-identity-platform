import type { TrustedTenantContext } from '@eip/tenant-context';
import type { AttributeMapping, GroupRoleMapping } from '../entities/mapping.entity.js';
import type {
  PermissionDefinition,
  Role,
  RoleAssignmentSource,
  UserRoleAssignment,
} from '../entities/role.entity.js';

export interface RoleWithPermissions {
  readonly role: Role;
  readonly permissions: string[];
}

export interface AuthorizationRepositoryPort {
  listPermissions(): Promise<PermissionDefinition[]>;
  findPermissionsByKeys(keys: readonly string[]): Promise<PermissionDefinition[]>;

  listRoles(context: TrustedTenantContext): Promise<RoleWithPermissions[]>;
  findRoleById(context: TrustedTenantContext, roleId: string): Promise<RoleWithPermissions | null>;
  findRoleBySlug(context: TrustedTenantContext, slug: string): Promise<RoleWithPermissions | null>;
  createRole(
    context: TrustedTenantContext,
    role: Role,
    permissionIds: readonly string[],
  ): Promise<void>;
  updateRole(
    context: TrustedTenantContext,
    role: Role,
    permissionIds?: readonly string[],
  ): Promise<void>;
  deleteRole(context: TrustedTenantContext, roleId: string): Promise<boolean>;

  listUserRoles(context: TrustedTenantContext, userId: string): Promise<UserRoleAssignment[]>;
  getEffectiveAccess(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<{ roles: string[]; permissions: string[] }>;
  assignUserRole(params: {
    context: TrustedTenantContext;
    id: string;
    userId: string;
    roleId: string;
    assignmentSource: RoleAssignmentSource;
    sourceMappingId?: string | null | undefined;
    assignedBy?: string | null | undefined;
  }): Promise<void>;
  removeUserRole(params: {
    context: TrustedTenantContext;
    userId: string;
    roleId: string;
    assignmentSource?: RoleAssignmentSource | undefined;
  }): Promise<boolean>;
  replaceMappedUserRoles(params: {
    context: TrustedTenantContext;
    userId: string;
    assignmentSource: 'JIT_GROUP_MAPPING' | 'SCIM_GROUP_MAPPING';
    desiredAssignments: ReadonlyArray<{ id: string; roleId: string; sourceMappingId: string }>;
  }): Promise<void>;

  createGroupRoleMapping(context: TrustedTenantContext, mapping: GroupRoleMapping): Promise<void>;
  findGroupRoleMappingById(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<GroupRoleMapping | null>;
  listGroupRoleMappings(
    context: TrustedTenantContext,
    providerId?: string,
  ): Promise<GroupRoleMapping[]>;
  updateGroupRoleMapping(context: TrustedTenantContext, mapping: GroupRoleMapping): Promise<void>;
  deleteGroupRoleMapping(context: TrustedTenantContext, mappingId: string): Promise<boolean>;

  createAttributeMapping(context: TrustedTenantContext, mapping: AttributeMapping): Promise<void>;
  findAttributeMappingById(
    context: TrustedTenantContext,
    mappingId: string,
  ): Promise<AttributeMapping | null>;
  listAttributeMappings(
    context: TrustedTenantContext,
    providerId?: string,
  ): Promise<AttributeMapping[]>;
  updateAttributeMapping(context: TrustedTenantContext, mapping: AttributeMapping): Promise<void>;
  deleteAttributeMapping(context: TrustedTenantContext, mappingId: string): Promise<boolean>;
}
