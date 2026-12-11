import type { TrustedTenantContext } from '@eip/tenant-context';
import type { TenantSettings } from '../entities/tenant-settings.entity.js';
import type { Tenant } from '../entities/tenant.entity.js';
import type { TenantStatus } from '../value-objects/tenant-status.vo.js';

export interface ListTenantsFilter {
  readonly page: number;
  readonly pageSize: number;
  readonly status?: TenantStatus | undefined;
}

export interface PaginatedTenants {
  readonly items: Tenant[];
  readonly totalItems: number;
}

export interface TenantRepositoryPort {
  createWithSettings(tenant: Tenant, settings: TenantSettings): Promise<void>;
  findById(context: TrustedTenantContext): Promise<Tenant | null>;
  findByIdPlatform(tenantId: string): Promise<Tenant | null>;
  findBySlugPlatform(slug: string): Promise<Tenant | null>;
  listPlatform(filter: ListTenantsFilter): Promise<PaginatedTenants>;
  update(context: TrustedTenantContext, tenant: Tenant): Promise<void>;
  findSettings(context: TrustedTenantContext): Promise<TenantSettings | null>;
  updateSettings(context: TrustedTenantContext, settings: TenantSettings): Promise<void>;
}
