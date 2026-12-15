import { DomainRuleError, Entity, ForbiddenError } from '@eip/shared-kernel';

export const ROLE_SCOPES = ['PLATFORM', 'TENANT'] as const;
export type RoleScope = (typeof ROLE_SCOPES)[number];

export const ASSIGNMENT_SOURCES = [
  'MANUAL',
  'JIT_GROUP_MAPPING',
  'SCIM_GROUP_MAPPING',
  'JIT_DEFAULT',
] as const;
export type RoleAssignmentSource = (typeof ASSIGNMENT_SOURCES)[number];

const ROLE_SLUG_REGEX = /^[a-z0-9](?:[a-z0-9-]{1,98}[a-z0-9])?$/;

export interface PermissionDefinition {
  readonly id: string;
  readonly key: string;
  readonly description: string;
  readonly scope: RoleScope;
}

export interface RoleProps {
  tenantId: string | null;
  slug: string;
  name: string;
  description: string;
  scope: RoleScope;
  isSystem: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export class Role extends Entity<RoleProps> {
  private constructor(id: string, props: RoleProps) {
    super(id, props);
  }

  public get tenantId(): string | null {
    return this.props.tenantId;
  }
  public get slug(): string {
    return this.props.slug;
  }
  public get name(): string {
    return this.props.name;
  }
  public get description(): string {
    return this.props.description;
  }
  public get scope(): RoleScope {
    return this.props.scope;
  }
  public get isSystem(): boolean {
    return this.props.isSystem;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  public static createCustom(params: {
    id: string;
    tenantId: string;
    slug: string;
    name: string;
    description?: string | undefined;
  }): Role {
    const normalizedSlug = params.slug.trim().toLowerCase();
    if (!ROLE_SLUG_REGEX.test(normalizedSlug)) {
      throw new DomainRuleError(
        'Role slug must be 3-100 characters, lowercase alphanumeric with internal hyphens',
      );
    }
    const now = new Date();
    return new Role(params.id, {
      tenantId: params.tenantId,
      slug: normalizedSlug,
      name: params.name.trim(),
      description: params.description?.trim() ?? '',
      scope: 'TENANT',
      isSystem: false,
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: RoleProps): Role {
    return new Role(id, props);
  }

  public assertMutable(): void {
    if (this.props.isSystem) {
      throw new ForbiddenError(`System role '${this.props.slug}' cannot be modified or deleted`);
    }
  }

  public update(patch: { name?: string | undefined; description?: string | undefined }): void {
    this.assertMutable();
    if (patch.name !== undefined) {
      this.props.name = patch.name.trim();
    }
    if (patch.description !== undefined) {
      this.props.description = patch.description.trim();
    }
    this.props.updatedAt = new Date();
  }
}

export interface UserRoleAssignment {
  readonly id: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly roleId: string;
  readonly roleSlug: string;
  readonly roleName: string;
  readonly assignmentSource: RoleAssignmentSource;
  readonly sourceMappingId: string | null;
  readonly assignedBy: string | null;
  readonly createdAt: Date;
}
