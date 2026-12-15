import { Entity } from '@eip/shared-kernel';

export interface ScimTokenProps {
  tenantId: string;
  name: string;
  tokenPrefix: string;
  tokenHash: string;
  createdBy: string | null;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
}

export class ScimToken extends Entity<ScimTokenProps> {
  private constructor(id: string, props: ScimTokenProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get name(): string {
    return this.props.name;
  }
  public get tokenPrefix(): string {
    return this.props.tokenPrefix;
  }
  public get tokenHash(): string {
    return this.props.tokenHash;
  }
  public get createdBy(): string | null {
    return this.props.createdBy;
  }
  public get expiresAt(): Date | null {
    return this.props.expiresAt;
  }
  public get lastUsedAt(): Date | null {
    return this.props.lastUsedAt;
  }
  public get revokedAt(): Date | null {
    return this.props.revokedAt;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    name: string;
    tokenPrefix: string;
    tokenHash: string;
    createdBy?: string | null | undefined;
    expiresAt?: Date | null | undefined;
  }): ScimToken {
    return new ScimToken(params.id, {
      tenantId: params.tenantId,
      name: params.name.trim(),
      tokenPrefix: params.tokenPrefix,
      tokenHash: params.tokenHash,
      createdBy: params.createdBy ?? null,
      expiresAt: params.expiresAt ?? null,
      lastUsedAt: null,
      revokedAt: null,
      createdAt: new Date(),
    });
  }

  public static rehydrate(id: string, props: ScimTokenProps): ScimToken {
    return new ScimToken(id, props);
  }

  public isUsable(now: Date = new Date()): boolean {
    if (this.props.revokedAt !== null) return false;
    if (this.props.expiresAt !== null && now.getTime() >= this.props.expiresAt.getTime()) {
      return false;
    }
    return true;
  }
}
