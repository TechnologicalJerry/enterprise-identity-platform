import { Entity } from '@eip/shared-kernel';

export interface RefreshTokenProps {
  tenantId: string;
  sessionId: string;
  userId: string;
  tokenFamilyId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  revokedAt: Date | null;
  replacedByTokenId: string | null;
  createdAt: Date;
}

export class RefreshToken extends Entity<RefreshTokenProps> {
  private constructor(id: string, props: RefreshTokenProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get sessionId(): string {
    return this.props.sessionId;
  }
  public get userId(): string {
    return this.props.userId;
  }
  public get tokenFamilyId(): string {
    return this.props.tokenFamilyId;
  }
  public get tokenHash(): string {
    return this.props.tokenHash;
  }
  public get expiresAt(): Date {
    return this.props.expiresAt;
  }
  public get usedAt(): Date | null {
    return this.props.usedAt;
  }
  public get revokedAt(): Date | null {
    return this.props.revokedAt;
  }
  public get replacedByTokenId(): string | null {
    return this.props.replacedByTokenId;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    sessionId: string;
    userId: string;
    tokenFamilyId: string;
    tokenHash: string;
    ttlDays: number;
    now?: Date | undefined;
  }): RefreshToken {
    const now = params.now ?? new Date();
    return new RefreshToken(params.id, {
      tenantId: params.tenantId,
      sessionId: params.sessionId,
      userId: params.userId,
      tokenFamilyId: params.tokenFamilyId,
      tokenHash: params.tokenHash,
      expiresAt: new Date(now.getTime() + params.ttlDays * 86_400_000),
      usedAt: null,
      revokedAt: null,
      replacedByTokenId: null,
      createdAt: now,
    });
  }

  public static rehydrate(id: string, props: RefreshTokenProps): RefreshToken {
    return new RefreshToken(id, props);
  }

  public isReused(): boolean {
    return this.props.usedAt !== null;
  }

  public isValid(now: Date = new Date()): boolean {
    return (
      this.props.usedAt === null &&
      this.props.revokedAt === null &&
      now.getTime() < this.props.expiresAt.getTime()
    );
  }
}
