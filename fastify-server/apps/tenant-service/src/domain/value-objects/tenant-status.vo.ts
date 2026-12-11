import { DomainRuleError } from '@eip/shared-kernel';

export const TENANT_STATUSES = ['PROVISIONING', 'ACTIVE', 'SUSPENDED', 'DELETED'] as const;
export type TenantStatus = (typeof TENANT_STATUSES)[number];

export const ISOLATION_TIERS = ['SHARED_RLS', 'DEDICATED_SCHEMA'] as const;
export type IsolationTier = (typeof ISOLATION_TIERS)[number];

const ALLOWED_TRANSITIONS: Record<TenantStatus, readonly TenantStatus[]> = {
  PROVISIONING: ['ACTIVE', 'SUSPENDED', 'DELETED'],
  ACTIVE: ['SUSPENDED', 'DELETED'],
  SUSPENDED: ['ACTIVE', 'DELETED'],
  DELETED: [],
};

export function assertValidTenantStatusTransition(from: TenantStatus, to: TenantStatus): void {
  if (from === to) {
    throw new DomainRuleError(`Tenant is already in '${to}' status`);
  }
  const allowed = ALLOWED_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    throw new DomainRuleError(`Invalid tenant lifecycle transition from '${from}' to '${to}'`);
  }
}
