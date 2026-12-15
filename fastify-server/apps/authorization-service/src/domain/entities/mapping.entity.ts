import { DomainRuleError, Entity } from '@eip/shared-kernel';

export const ALLOWED_ATTRIBUTE_TARGET_FIELDS = [
  'externalId',
  'email',
  'givenName',
  'familyName',
  'displayName',
  'department',
  'jobTitle',
  'employeeId',
  'organization',
  'groups',
] as const;
export type AllowedAttributeTargetField = (typeof ALLOWED_ATTRIBUTE_TARGET_FIELDS)[number];

export const ATTRIBUTE_TRANSFORMATIONS = ['none', 'lowercase', 'uppercase', 'trim'] as const;
export type AttributeTransformation = (typeof ATTRIBUTE_TRANSFORMATIONS)[number];

export interface GroupRoleMappingProps {
  tenantId: string;
  providerId: string | null;
  externalGroupIdentifier: string;
  groupId: string | null;
  roleId: string;
  priority: number;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export class GroupRoleMapping extends Entity<GroupRoleMappingProps> {
  private constructor(id: string, props: GroupRoleMappingProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get providerId(): string | null {
    return this.props.providerId;
  }
  public get externalGroupIdentifier(): string {
    return this.props.externalGroupIdentifier;
  }
  public get groupId(): string | null {
    return this.props.groupId;
  }
  public get roleId(): string {
    return this.props.roleId;
  }
  public get priority(): number {
    return this.props.priority;
  }
  public get enabled(): boolean {
    return this.props.enabled;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    providerId?: string | null | undefined;
    externalGroupIdentifier: string;
    groupId?: string | null | undefined;
    roleId: string;
    priority?: number | undefined;
    enabled?: boolean | undefined;
  }): GroupRoleMapping {
    const trimmedGroup = params.externalGroupIdentifier.trim();
    if (!trimmedGroup) {
      throw new DomainRuleError('externalGroupIdentifier must not be empty');
    }
    const priority = params.priority ?? 100;
    if (priority < 1 || priority > 10_000) {
      throw new DomainRuleError('Mapping priority must be between 1 and 10000');
    }
    const now = new Date();
    return new GroupRoleMapping(params.id, {
      tenantId: params.tenantId,
      providerId: params.providerId ?? null,
      externalGroupIdentifier: trimmedGroup,
      groupId: params.groupId ?? null,
      roleId: params.roleId,
      priority,
      enabled: params.enabled ?? true,
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: GroupRoleMappingProps): GroupRoleMapping {
    return new GroupRoleMapping(id, props);
  }

  public update(patch: {
    externalGroupIdentifier?: string | undefined;
    roleId?: string | undefined;
    priority?: number | undefined;
    enabled?: boolean | undefined;
  }): void {
    if (patch.externalGroupIdentifier !== undefined) {
      const trimmed = patch.externalGroupIdentifier.trim();
      if (!trimmed) throw new DomainRuleError('externalGroupIdentifier must not be empty');
      this.props.externalGroupIdentifier = trimmed;
    }
    if (patch.roleId !== undefined) this.props.roleId = patch.roleId;
    if (patch.priority !== undefined) {
      if (patch.priority < 1 || patch.priority > 10_000) {
        throw new DomainRuleError('Mapping priority must be between 1 and 10000');
      }
      this.props.priority = patch.priority;
    }
    if (patch.enabled !== undefined) this.props.enabled = patch.enabled;
    this.props.updatedAt = new Date();
  }
}

export interface AttributeMappingProps {
  tenantId: string;
  providerId: string;
  sourceAttribute: string;
  targetField: AllowedAttributeTargetField;
  required: boolean;
  defaultValue: string | null;
  transformation: AttributeTransformation;
  version: number;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export class AttributeMapping extends Entity<AttributeMappingProps> {
  private constructor(id: string, props: AttributeMappingProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get providerId(): string {
    return this.props.providerId;
  }
  public get sourceAttribute(): string {
    return this.props.sourceAttribute;
  }
  public get targetField(): AllowedAttributeTargetField {
    return this.props.targetField;
  }
  public get required(): boolean {
    return this.props.required;
  }
  public get defaultValue(): string | null {
    return this.props.defaultValue;
  }
  public get transformation(): AttributeTransformation {
    return this.props.transformation;
  }
  public get version(): number {
    return this.props.version;
  }
  public get enabled(): boolean {
    return this.props.enabled;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    providerId: string;
    sourceAttribute: string;
    targetField: AllowedAttributeTargetField;
    required?: boolean | undefined;
    defaultValue?: string | null | undefined;
    transformation?: AttributeTransformation | undefined;
    enabled?: boolean | undefined;
  }): AttributeMapping {
    const source = params.sourceAttribute.trim();
    if (!source) {
      throw new DomainRuleError('sourceAttribute must not be empty');
    }
    const now = new Date();
    return new AttributeMapping(params.id, {
      tenantId: params.tenantId,
      providerId: params.providerId,
      sourceAttribute: source,
      targetField: params.targetField,
      required: params.required ?? false,
      defaultValue: params.defaultValue ?? null,
      transformation: params.transformation ?? 'none',
      version: 1,
      enabled: params.enabled ?? true,
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: AttributeMappingProps): AttributeMapping {
    return new AttributeMapping(id, props);
  }

  public update(patch: {
    sourceAttribute?: string | undefined;
    targetField?: AllowedAttributeTargetField | undefined;
    required?: boolean | undefined;
    defaultValue?: string | null | undefined;
    transformation?: AttributeTransformation | undefined;
    enabled?: boolean | undefined;
  }): void {
    if (patch.sourceAttribute !== undefined) {
      const trimmed = patch.sourceAttribute.trim();
      if (!trimmed) throw new DomainRuleError('sourceAttribute must not be empty');
      this.props.sourceAttribute = trimmed;
    }
    if (patch.targetField !== undefined) this.props.targetField = patch.targetField;
    if (patch.required !== undefined) this.props.required = patch.required;
    if (patch.defaultValue !== undefined) this.props.defaultValue = patch.defaultValue;
    if (patch.transformation !== undefined) this.props.transformation = patch.transformation;
    if (patch.enabled !== undefined) this.props.enabled = patch.enabled;
    this.props.version += 1;
    this.props.updatedAt = new Date();
  }
}
