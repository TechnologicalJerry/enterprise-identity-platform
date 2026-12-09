export const TENANT_EVENT_TYPES = {
  TENANT_CREATED: 'tenant.created',
  TENANT_UPDATED: 'tenant.updated',
  TENANT_STATUS_CHANGED: 'tenant.status_changed',
  TENANT_SETTINGS_UPDATED: 'tenant.settings_updated',
  DOMAIN_REGISTERED: 'tenant.domain.registered',
  DOMAIN_VERIFIED: 'tenant.domain.verified',
  DOMAIN_REVALIDATION_FAILED: 'tenant.domain.revalidation_failed',
  DOMAIN_REMOVED: 'tenant.domain.removed',
} as const;

export interface TenantCreatedPayload {
  readonly tenantId: string;
  readonly slug: string;
  readonly name: string;
  readonly organizationName: string;
}

export interface DomainVerifiedPayload {
  readonly tenantId: string;
  readonly domainId: string;
  readonly domainName: string;
  readonly verifiedAt: string;
}
