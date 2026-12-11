import { AggregateRoot, DomainRuleError } from '@eip/shared-kernel';
import { TENANT_EVENT_TYPES } from '@eip/event-contracts';
import { createTenantDomainEvent } from '../events/tenant.events.js';
import { DomainName } from '../value-objects/domain-name.vo.js';
import type {
  DomainVerificationMethod,
  DomainVerificationStatus,
} from '../value-objects/domain-verification-status.vo.js';

export interface TenantDomainProps {
  tenantId: string;
  domainName: DomainName;
  isPrimary: boolean;
  status: DomainVerificationStatus;
  verificationMethod: DomainVerificationMethod;
  verificationRecordName: string;
  verificationToken: string;
  verificationAttempts: number;
  lastCheckedAt: Date | null;
  verifiedAt: Date | null;
  expiresAt: Date;
  nextRevalidationAt: Date | null;
  failureReason: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export class TenantDomain extends AggregateRoot<TenantDomainProps> {
  private constructor(id: string, props: TenantDomainProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get domainName(): string {
    return this.props.domainName.value;
  }
  public get isPrimary(): boolean {
    return this.props.isPrimary;
  }
  public get status(): DomainVerificationStatus {
    return this.props.status;
  }
  public get verificationMethod(): DomainVerificationMethod {
    return this.props.verificationMethod;
  }
  public get verificationRecordName(): string {
    return this.props.verificationRecordName;
  }
  public get verificationToken(): string {
    return this.props.verificationToken;
  }
  public get expectedTxtRecordValue(): string {
    return `eip-verification=${this.props.verificationToken}`;
  }
  public get verificationAttempts(): number {
    return this.props.verificationAttempts;
  }
  public get lastCheckedAt(): Date | null {
    return this.props.lastCheckedAt;
  }
  public get verifiedAt(): Date | null {
    return this.props.verifiedAt;
  }
  public get expiresAt(): Date {
    return this.props.expiresAt;
  }
  public get nextRevalidationAt(): Date | null {
    return this.props.nextRevalidationAt;
  }
  public get failureReason(): string | null {
    return this.props.failureReason;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  public static register(params: {
    id: string;
    eventId: string;
    tenantId: string;
    domainName: string;
    verificationToken: string;
    isPrimary: boolean;
    expiryHours: number;
    correlationId?: string | undefined;
  }): TenantDomain {
    const domainVo = DomainName.create(params.domainName);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + params.expiryHours * 3_600_000);

    const domain = new TenantDomain(params.id, {
      tenantId: params.tenantId,
      domainName: domainVo,
      isPrimary: params.isPrimary,
      status: 'PENDING',
      verificationMethod: 'DNS_TXT',
      verificationRecordName: domainVo.verificationRecordName,
      verificationToken: params.verificationToken,
      verificationAttempts: 0,
      lastCheckedAt: null,
      verifiedAt: null,
      expiresAt,
      nextRevalidationAt: null,
      failureReason: null,
      createdAt: now,
      updatedAt: now,
    });

    domain.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.DOMAIN_REGISTERED,
        aggregateId: domain.id,
        aggregateType: 'TenantDomain',
        tenantId: domain.tenantId,
        correlationId: params.correlationId,
        payload: {
          tenantId: domain.tenantId,
          domainId: domain.id,
          domainName: domain.domainName,
        },
      }),
    );

    return domain;
  }

  public static rehydrate(params: {
    id: string;
    tenantId: string;
    domainName: string;
    isPrimary: boolean;
    status: DomainVerificationStatus;
    verificationMethod: DomainVerificationMethod;
    verificationRecordName: string;
    verificationToken: string;
    verificationAttempts: number;
    lastCheckedAt: Date | null;
    verifiedAt: Date | null;
    expiresAt: Date;
    nextRevalidationAt: Date | null;
    failureReason: string | null;
    createdAt: Date;
    updatedAt: Date;
  }): TenantDomain {
    return new TenantDomain(params.id, {
      tenantId: params.tenantId,
      domainName: DomainName.create(params.domainName),
      isPrimary: params.isPrimary,
      status: params.status,
      verificationMethod: params.verificationMethod,
      verificationRecordName: params.verificationRecordName,
      verificationToken: params.verificationToken,
      verificationAttempts: params.verificationAttempts,
      lastCheckedAt: params.lastCheckedAt,
      verifiedAt: params.verifiedAt,
      expiresAt: params.expiresAt,
      nextRevalidationAt: params.nextRevalidationAt,
      failureReason: params.failureReason,
      createdAt: params.createdAt,
      updatedAt: params.updatedAt,
    });
  }

  public isChallengeExpired(now: Date = new Date()): boolean {
    return this.props.status !== 'VERIFIED' && now.getTime() > this.props.expiresAt.getTime();
  }

  public markVerified(params: {
    revalidationIntervalDays: number;
    eventId: string;
    correlationId?: string | undefined;
    now?: Date | undefined;
  }): void {
    const now = params.now ?? new Date();
    this.props.status = 'VERIFIED';
    this.props.verificationAttempts += 1;
    this.props.lastCheckedAt = now;
    this.props.verifiedAt = this.props.verifiedAt ?? now;
    this.props.nextRevalidationAt = new Date(
      now.getTime() + params.revalidationIntervalDays * 86_400_000,
    );
    this.props.failureReason = null;
    this.props.updatedAt = now;

    this.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.DOMAIN_VERIFIED,
        aggregateId: this.id,
        aggregateType: 'TenantDomain',
        tenantId: this.tenantId,
        correlationId: params.correlationId,
        payload: {
          tenantId: this.tenantId,
          domainId: this.id,
          domainName: this.domainName,
          verifiedAt: this.props.verifiedAt.toISOString(),
        },
      }),
    );
  }

  public recordVerificationFailure(params: { reason: string; now?: Date | undefined }): void {
    const now = params.now ?? new Date();
    this.props.verificationAttempts += 1;
    this.props.lastCheckedAt = now;
    this.props.failureReason = params.reason;
    this.props.status = this.isChallengeExpired(now) ? 'EXPIRED' : 'FAILED';
    this.props.updatedAt = now;
  }

  public markRevalidationFailed(params: {
    reason: string;
    eventId: string;
    correlationId?: string | undefined;
    now?: Date | undefined;
  }): void {
    if (this.props.status !== 'VERIFIED') {
      throw new DomainRuleError('Only a verified domain can fail ownership revalidation');
    }
    const now = params.now ?? new Date();
    this.props.verificationAttempts += 1;
    this.props.lastCheckedAt = now;
    this.props.status = 'REVOKED';
    this.props.isPrimary = false;
    this.props.failureReason = params.reason;
    this.props.nextRevalidationAt = null;
    this.props.updatedAt = now;

    this.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.DOMAIN_REVALIDATION_FAILED,
        aggregateId: this.id,
        aggregateType: 'TenantDomain',
        tenantId: this.tenantId,
        correlationId: params.correlationId,
        payload: {
          tenantId: this.tenantId,
          domainId: this.id,
          domainName: this.domainName,
          reason: params.reason,
        },
      }),
    );
  }

  public regenerateChallenge(params: {
    verificationToken: string;
    expiryHours: number;
    now?: Date | undefined;
  }): void {
    if (this.props.status === 'VERIFIED') {
      throw new DomainRuleError('Cannot regenerate challenge for an already verified domain');
    }
    const now = params.now ?? new Date();
    this.props.verificationToken = params.verificationToken;
    this.props.status = 'PENDING';
    this.props.failureReason = null;
    this.props.expiresAt = new Date(now.getTime() + params.expiryHours * 3_600_000);
    this.props.updatedAt = now;
  }

  public setPrimary(isPrimary: boolean): void {
    if (isPrimary && this.props.status !== 'VERIFIED') {
      throw new DomainRuleError('Only a verified domain can be marked as primary');
    }
    this.props.isPrimary = isPrimary;
    this.props.updatedAt = new Date();
  }
}
