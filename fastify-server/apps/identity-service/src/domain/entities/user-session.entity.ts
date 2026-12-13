import { Entity } from '@eip/shared-kernel';

export type SessionAuthMethod = 'LOCAL' | 'OIDC' | 'SAML';

export interface UserSessionProps {
  tenantId: string;
  userId: string;
  authMethod: SessionAuthMethod;
  providerId: string | null;
  externalSubject: string | null;
  mfaVerified: boolean;
  ipAddress: string | null;
  userAgent: string | null;
  expiresAt: Date;
  idleExpiresAt: Date;
  lastActivityAt: Date;
  revokedAt: Date | null;
  revokedReason: string | null;
  createdAt: Date;
}

export class UserSession extends Entity<UserSessionProps> {
  private constructor(id: string, props: UserSessionProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get userId(): string {
    return this.props.userId;
  }
  public get authMethod(): SessionAuthMethod {
    return this.props.authMethod;
  }
  public get providerId(): string | null {
    return this.props.providerId;
  }
  public get externalSubject(): string | null {
    return this.props.externalSubject;
  }
  public get mfaVerified(): boolean {
    return this.props.mfaVerified;
  }
  public get ipAddress(): string | null {
    return this.props.ipAddress;
  }
  public get userAgent(): string | null {
    return this.props.userAgent;
  }
  public get expiresAt(): Date {
    return this.props.expiresAt;
  }
  public get idleExpiresAt(): Date {
    return this.props.idleExpiresAt;
  }
  public get lastActivityAt(): Date {
    return this.props.lastActivityAt;
  }
  public get revokedAt(): Date | null {
    return this.props.revokedAt;
  }
  public get revokedReason(): string | null {
    return this.props.revokedReason;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    userId: string;
    authMethod: SessionAuthMethod;
    providerId?: string | null | undefined;
    externalSubject?: string | null | undefined;
    mfaVerified: boolean;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
    sessionTtlSeconds: number;
    idleTimeoutSeconds: number;
    now?: Date | undefined;
  }): UserSession {
    const now = params.now ?? new Date();
    const expiresAt = new Date(now.getTime() + params.sessionTtlSeconds * 1000);
    const idleExpiresAt = new Date(
      Math.min(expiresAt.getTime(), now.getTime() + params.idleTimeoutSeconds * 1000),
    );
    return new UserSession(params.id, {
      tenantId: params.tenantId,
      userId: params.userId,
      authMethod: params.authMethod,
      providerId: params.providerId ?? null,
      externalSubject: params.externalSubject ?? null,
      mfaVerified: params.mfaVerified,
      ipAddress: params.ipAddress ?? null,
      userAgent: params.userAgent ?? null,
      expiresAt,
      idleExpiresAt,
      lastActivityAt: now,
      revokedAt: null,
      revokedReason: null,
      createdAt: now,
    });
  }

  public static rehydrate(id: string, props: UserSessionProps): UserSession {
    return new UserSession(id, props);
  }

  public isActive(now: Date = new Date()): boolean {
    if (this.props.revokedAt !== null) return false;
    const nowMs = now.getTime();
    return nowMs < this.props.expiresAt.getTime() && nowMs < this.props.idleExpiresAt.getTime();
  }

  public touch(idleTimeoutSeconds: number, now: Date = new Date()): void {
    this.props.lastActivityAt = now;
    this.props.idleExpiresAt = new Date(
      Math.min(this.props.expiresAt.getTime(), now.getTime() + idleTimeoutSeconds * 1000),
    );
  }

  public revoke(reason: string, now: Date = new Date()): void {
    this.props.revokedAt = now;
    this.props.revokedReason = reason;
  }
}
