import { AggregateRoot, DomainRuleError } from '@eip/shared-kernel';
import { TENANT_EVENT_TYPES } from '@eip/event-contracts';
import { createTenantDomainEvent } from '../events/tenant.events.js';
import { TenantSlug } from '../value-objects/tenant-slug.vo.js';
import {
  assertValidTenantStatusTransition,
  type IsolationTier,
  type TenantStatus,
} from '../value-objects/tenant-status.vo.js';

export interface TenantProps {
  name: string;
  slug: TenantSlug;
  organizationName: string;
  status: TenantStatus;
  isolationTier: IsolationTier;
  createdAt: Date;
  updatedAt: Date;
  deletedAt: Date | null;
}

export class Tenant extends AggregateRoot<TenantProps> {
  private constructor(id: string, props: TenantProps) {
    super(id, props);
  }

  public get name(): string {
    return this.props.name;
  }

  public get slug(): string {
    return this.props.slug.value;
  }

  public get organizationName(): string {
    return this.props.organizationName;
  }

  public get status(): TenantStatus {
    return this.props.status;
  }

  public get isolationTier(): IsolationTier {
    return this.props.isolationTier;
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

  public static create(params: {
    id: string;
    eventId: string;
    name: string;
    slug: string;
    organizationName: string;
    isolationTier?: IsolationTier | undefined;
    initialStatus?: TenantStatus | undefined;
    correlationId?: string | undefined;
  }): Tenant {
    const trimmedName = params.name.trim();
    const trimmedOrg = params.organizationName.trim();
    if (trimmedName.length < 2 || trimmedName.length > 200) {
      throw new DomainRuleError('Tenant name must be between 2 and 200 characters');
    }
    if (trimmedOrg.length < 2 || trimmedOrg.length > 200) {
      throw new DomainRuleError('Organization name must be between 2 and 200 characters');
    }

    const now = new Date();
    const tenant = new Tenant(params.id, {
      name: trimmedName,
      slug: TenantSlug.create(params.slug),
      organizationName: trimmedOrg,
      status: params.initialStatus ?? 'ACTIVE',
      isolationTier: params.isolationTier ?? 'SHARED_RLS',
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    });

    tenant.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.TENANT_CREATED,
        aggregateId: tenant.id,
        aggregateType: 'Tenant',
        tenantId: tenant.id,
        correlationId: params.correlationId,
        payload: {
          tenantId: tenant.id,
          slug: tenant.slug,
          name: tenant.name,
          organizationName: tenant.organizationName,
        },
      }),
    );

    return tenant;
  }

  public static rehydrate(params: {
    id: string;
    name: string;
    slug: string;
    organizationName: string;
    status: TenantStatus;
    isolationTier: IsolationTier;
    createdAt: Date;
    updatedAt: Date;
    deletedAt: Date | null;
  }): Tenant {
    return new Tenant(params.id, {
      name: params.name,
      slug: TenantSlug.create(params.slug),
      organizationName: params.organizationName,
      status: params.status,
      isolationTier: params.isolationTier,
      createdAt: params.createdAt,
      updatedAt: params.updatedAt,
      deletedAt: params.deletedAt,
    });
  }

  public updateDetails(params: {
    name?: string | undefined;
    organizationName?: string | undefined;
    eventId: string;
    correlationId?: string | undefined;
  }): void {
    if (this.props.status === 'DELETED') {
      throw new DomainRuleError('Cannot update a deleted tenant');
    }

    if (params.name !== undefined) {
      const trimmed = params.name.trim();
      if (trimmed.length < 2 || trimmed.length > 200) {
        throw new DomainRuleError('Tenant name must be between 2 and 200 characters');
      }
      this.props.name = trimmed;
    }

    if (params.organizationName !== undefined) {
      const trimmedOrg = params.organizationName.trim();
      if (trimmedOrg.length < 2 || trimmedOrg.length > 200) {
        throw new DomainRuleError('Organization name must be between 2 and 200 characters');
      }
      this.props.organizationName = trimmedOrg;
    }

    this.props.updatedAt = new Date();
    this.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.TENANT_UPDATED,
        aggregateId: this.id,
        aggregateType: 'Tenant',
        tenantId: this.id,
        correlationId: params.correlationId,
        payload: {
          tenantId: this.id,
          name: this.props.name,
          organizationName: this.props.organizationName,
        },
      }),
    );
  }

  public transitionStatus(params: {
    to: TenantStatus;
    eventId: string;
    correlationId?: string | undefined;
    reason?: string | undefined;
  }): void {
    assertValidTenantStatusTransition(this.props.status, params.to);
    const previous = this.props.status;
    this.props.status = params.to;
    const now = new Date();
    this.props.updatedAt = now;
    if (params.to === 'DELETED') {
      this.props.deletedAt = now;
    }

    this.addDomainEvent(
      createTenantDomainEvent({
        eventId: params.eventId,
        eventType: TENANT_EVENT_TYPES.TENANT_STATUS_CHANGED,
        aggregateId: this.id,
        aggregateType: 'Tenant',
        tenantId: this.id,
        correlationId: params.correlationId,
        payload: {
          tenantId: this.id,
          fromStatus: previous,
          toStatus: params.to,
          reason: params.reason ?? null,
        },
      }),
    );
  }

  public isOperational(): boolean {
    return this.props.status === 'ACTIVE';
  }
}
