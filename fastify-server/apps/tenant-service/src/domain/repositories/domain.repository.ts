import type { TrustedTenantContext } from '@eip/tenant-context';
import type { TenantDomain } from '../entities/domain.entity.js';
import type { Tenant } from '../entities/tenant.entity.js';

export interface VerifiedDomainResolution {
  readonly tenant: Tenant;
  readonly domain: TenantDomain;
}

export interface DomainRepositoryPort {
  create(context: TrustedTenantContext, domain: TenantDomain): Promise<void>;
  findById(context: TrustedTenantContext, domainId: string): Promise<TenantDomain | null>;
  findByDomainName(context: TrustedTenantContext, domainName: string): Promise<TenantDomain | null>;
  listByTenant(context: TrustedTenantContext): Promise<TenantDomain[]>;
  update(context: TrustedTenantContext, domain: TenantDomain): Promise<void>;
  delete(context: TrustedTenantContext, domainId: string): Promise<boolean>;
  isDomainVerifiedByAnotherTenant(domainName: string, currentTenantId: string): Promise<boolean>;
  resolveVerifiedDomain(domainName: string): Promise<VerifiedDomainResolution | null>;
  clearPrimaryDomain(context: TrustedTenantContext, exceptDomainId: string): Promise<void>;
}
