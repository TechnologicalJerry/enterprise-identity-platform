import { Entity } from '@eip/shared-kernel';

export interface ExternalIdentityProps {
  tenantId: string;
  userId: string;
  providerId: string;
  providerSubject: string;
  email: string | null;
  attributes: Record<string, unknown>;
  lastAuthenticatedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class ExternalIdentity extends Entity<ExternalIdentityProps> {
  private constructor(id: string, props: ExternalIdentityProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get userId(): string {
    return this.props.userId;
  }
  public get providerId(): string {
    return this.props.providerId;
  }
  public get providerSubject(): string {
    return this.props.providerSubject;
  }
  public get email(): string | null {
    return this.props.email;
  }
  public get attributes(): Record<string, unknown> {
    return this.props.attributes;
  }
  public get lastAuthenticatedAt(): Date | null {
    return this.props.lastAuthenticatedAt;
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
    userId: string;
    providerId: string;
    providerSubject: string;
    email?: string | null | undefined;
    attributes?: Record<string, unknown> | undefined;
  }): ExternalIdentity {
    const now = new Date();
    return new ExternalIdentity(params.id, {
      tenantId: params.tenantId,
      userId: params.userId,
      providerId: params.providerId,
      providerSubject: params.providerSubject,
      email: params.email ? params.email.trim().toLowerCase() : null,
      attributes: params.attributes ?? {},
      lastAuthenticatedAt: now,
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: ExternalIdentityProps): ExternalIdentity {
    return new ExternalIdentity(id, props);
  }

  public recordAuthentication(params: {
    email?: string | null | undefined;
    attributes?: Record<string, unknown> | undefined;
    now?: Date | undefined;
  }): void {
    const now = params.now ?? new Date();
    if (params.email !== undefined) {
      this.props.email = params.email ? params.email.trim().toLowerCase() : null;
    }
    if (params.attributes !== undefined) {
      this.props.attributes = params.attributes;
    }
    this.props.lastAuthenticatedAt = now;
    this.props.updatedAt = now;
  }
}
