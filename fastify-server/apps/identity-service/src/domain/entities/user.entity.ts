import { AggregateRoot, DomainRuleError, ForbiddenError } from '@eip/shared-kernel';

export const USER_STATUSES = ['ACTIVE', 'DISABLED', 'PENDING', 'DELETED'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];
export type ProvisionedSource = 'MANUAL' | 'JIT' | 'SCIM';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface UserProps {
  tenantId: string;
  email: string;
  emailVerified: boolean;
  displayName: string | null;
  givenName: string | null;
  familyName: string | null;
  externalId: string | null;
  provisionedSource: ProvisionedSource;
  scimDeactivatedAt: Date | null;
  department: string | null;
  jobTitle: string | null;
  employeeId: string | null;
  organization: string | null;
  status: UserStatus;
  passwordHash: string | null;
  passwordUpdatedAt: Date | null;
  lastLoginAt: Date | null;
  profile: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
  deletedAt: Date | null;
}

export class User extends AggregateRoot<UserProps> {
  private constructor(id: string, props: UserProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get email(): string {
    return this.props.email;
  }
  public get emailVerified(): boolean {
    return this.props.emailVerified;
  }
  public get displayName(): string | null {
    return this.props.displayName;
  }
  public get givenName(): string | null {
    return this.props.givenName;
  }
  public get familyName(): string | null {
    return this.props.familyName;
  }
  public get externalId(): string | null {
    return this.props.externalId;
  }
  public get provisionedSource(): ProvisionedSource {
    return this.props.provisionedSource;
  }
  public get scimDeactivatedAt(): Date | null {
    return this.props.scimDeactivatedAt;
  }
  public get department(): string | null {
    return this.props.department;
  }
  public get jobTitle(): string | null {
    return this.props.jobTitle;
  }
  public get employeeId(): string | null {
    return this.props.employeeId;
  }
  public get organization(): string | null {
    return this.props.organization;
  }
  public get status(): UserStatus {
    return this.props.status;
  }
  public get passwordHash(): string | null {
    return this.props.passwordHash;
  }
  public get passwordUpdatedAt(): Date | null {
    return this.props.passwordUpdatedAt;
  }
  public get lastLoginAt(): Date | null {
    return this.props.lastLoginAt;
  }
  public get profile(): Record<string, unknown> {
    return this.props.profile;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }
  public get deletedAt(): Date | null {
    return this.props.deletedAt;
  }

  public static normalizeEmail(email: string): string {
    const normalized = email.trim().toLowerCase();
    if (!EMAIL_REGEX.test(normalized) || normalized.length > 320) {
      throw new DomainRuleError('Invalid email address');
    }
    return normalized;
  }

  public static create(params: {
    id: string;
    tenantId: string;
    email: string;
    emailVerified?: boolean | undefined;
    displayName?: string | null | undefined;
    givenName?: string | null | undefined;
    familyName?: string | null | undefined;
    externalId?: string | null | undefined;
    provisionedSource?: ProvisionedSource | undefined;
    department?: string | null | undefined;
    jobTitle?: string | null | undefined;
    employeeId?: string | null | undefined;
    organization?: string | null | undefined;
    status?: UserStatus | undefined;
    passwordHash?: string | null | undefined;
    profile?: Record<string, unknown> | undefined;
  }): User {
    const now = new Date();
    const passwordHash = params.passwordHash ?? null;
    return new User(params.id, {
      tenantId: params.tenantId,
      email: User.normalizeEmail(params.email),
      emailVerified: params.emailVerified ?? false,
      displayName: params.displayName ?? null,
      givenName: params.givenName ?? null,
      familyName: params.familyName ?? null,
      externalId: params.externalId ?? null,
      provisionedSource: params.provisionedSource ?? 'MANUAL',
      scimDeactivatedAt: null,
      department: params.department ?? null,
      jobTitle: params.jobTitle ?? null,
      employeeId: params.employeeId ?? null,
      organization: params.organization ?? null,
      status: params.status ?? 'ACTIVE',
      passwordHash,
      passwordUpdatedAt: passwordHash ? now : null,
      lastLoginAt: null,
      profile: params.profile ?? {},
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    });
  }

  public static rehydrate(id: string, props: UserProps): User {
    return new User(id, props);
  }

  public assertCanAuthenticate(): void {
    if (this.props.status !== 'ACTIVE') {
      throw new ForbiddenError(`User account is '${this.props.status}' and cannot authenticate`);
    }
  }

  public isScimDeactivated(): boolean {
    return this.props.scimDeactivatedAt !== null;
  }

  public updateProfile(patch: {
    displayName?: string | null | undefined;
    givenName?: string | null | undefined;
    familyName?: string | null | undefined;
    externalId?: string | null | undefined;
    department?: string | null | undefined;
    jobTitle?: string | null | undefined;
    employeeId?: string | null | undefined;
    organization?: string | null | undefined;
    emailVerified?: boolean | undefined;
    profile?: Record<string, unknown> | undefined;
  }): void {
    if (this.props.status === 'DELETED') {
      throw new DomainRuleError('Cannot update a deleted user');
    }
    if (patch.displayName !== undefined) this.props.displayName = patch.displayName;
    if (patch.givenName !== undefined) this.props.givenName = patch.givenName;
    if (patch.familyName !== undefined) this.props.familyName = patch.familyName;
    if (patch.externalId !== undefined) this.props.externalId = patch.externalId;
    if (patch.department !== undefined) this.props.department = patch.department;
    if (patch.jobTitle !== undefined) this.props.jobTitle = patch.jobTitle;
    if (patch.employeeId !== undefined) this.props.employeeId = patch.employeeId;
    if (patch.organization !== undefined) this.props.organization = patch.organization;
    if (patch.emailVerified !== undefined) this.props.emailVerified = patch.emailVerified;
    if (patch.profile !== undefined) {
      this.props.profile = { ...this.props.profile, ...patch.profile };
    }
    this.props.updatedAt = new Date();
  }

  public setPasswordHash(passwordHash: string): void {
    const now = new Date();
    this.props.passwordHash = passwordHash;
    this.props.passwordUpdatedAt = now;
    this.props.updatedAt = now;
  }

  public transitionStatus(to: UserStatus): void {
    if (this.props.status === 'DELETED') {
      throw new DomainRuleError('Cannot transition a deleted user');
    }
    if (this.props.status === to) {
      throw new DomainRuleError(`User is already in '${to}' status`);
    }
    const now = new Date();
    this.props.status = to;
    this.props.updatedAt = now;
    if (to === 'ACTIVE') {
      this.props.scimDeactivatedAt = null;
    }
    if (to === 'DELETED') {
      this.props.deletedAt = now;
    }
  }

  public recordLogin(now: Date = new Date()): void {
    this.props.lastLoginAt = now;
    this.props.updatedAt = now;
  }
}
