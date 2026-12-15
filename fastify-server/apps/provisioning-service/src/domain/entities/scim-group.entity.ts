import { Entity } from '@eip/shared-kernel';

export type GroupSource = 'MANUAL' | 'SCIM' | 'EXTERNAL_IDP';

export interface ScimGroupProps {
  tenantId: string;
  externalId: string | null;
  displayName: string;
  description: string | null;
  source: GroupSource;
  createdAt: Date;
  updatedAt: Date;
}

export class ScimGroup extends Entity<ScimGroupProps> {
  private constructor(id: string, props: ScimGroupProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get externalId(): string | null {
    return this.props.externalId;
  }
  public get displayName(): string {
    return this.props.displayName;
  }
  public get description(): string | null {
    return this.props.description;
  }
  public get source(): GroupSource {
    return this.props.source;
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
    externalId?: string | null | undefined;
    displayName: string;
    description?: string | null | undefined;
    source?: GroupSource | undefined;
  }): ScimGroup {
    const now = new Date();
    return new ScimGroup(params.id, {
      tenantId: params.tenantId,
      externalId: params.externalId ?? null,
      displayName: params.displayName.trim(),
      description: params.description ?? null,
      source: params.source ?? 'SCIM',
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: ScimGroupProps): ScimGroup {
    return new ScimGroup(id, props);
  }

  public update(patch: {
    displayName?: string | undefined;
    externalId?: string | null | undefined;
    description?: string | null | undefined;
  }): void {
    if (patch.displayName !== undefined) this.props.displayName = patch.displayName.trim();
    if (patch.externalId !== undefined) this.props.externalId = patch.externalId;
    if (patch.description !== undefined) this.props.description = patch.description;
    this.props.updatedAt = new Date();
  }
}
