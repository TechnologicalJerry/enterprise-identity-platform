import type { AuthMethod } from '../../domain/entities/tenant-settings.entity.js';
import type { TenantSettings } from '../../domain/entities/tenant-settings.entity.js';
import type { Tenant } from '../../domain/entities/tenant.entity.js';
import type { IsolationTier, TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';

export interface TenantSettingsDto {
  readonly id: string;
  readonly tenantId: string;
  readonly allowLocalAuth: boolean;
  readonly enforceSso: boolean;
  readonly requireMfa: boolean;
  readonly allowedAuthMethods: readonly AuthMethod[];
  readonly sessionTtlSeconds: number;
  readonly idleTimeoutSeconds: number;
  readonly jitProvisioningEnabled: boolean;
  readonly metadata: Record<string, unknown>;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface TenantDto {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly organizationName: string;
  readonly status: TenantStatus;
  readonly isolationTier: IsolationTier;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
  readonly settings?: TenantSettingsDto | undefined;
}

export function toTenantSettingsDto(settings: TenantSettings): TenantSettingsDto {
  return {
    id: settings.id,
    tenantId: settings.tenantId,
    allowLocalAuth: settings.allowLocalAuth,
    enforceSso: settings.enforceSso,
    requireMfa: settings.requireMfa,
    allowedAuthMethods: [...settings.allowedAuthMethods],
    sessionTtlSeconds: settings.sessionTtlSeconds,
    idleTimeoutSeconds: settings.idleTimeoutSeconds,
    jitProvisioningEnabled: settings.jitProvisioningEnabled,
    metadata: settings.metadata,
    createdAt: settings.createdAt.toISOString(),
    updatedAt: settings.updatedAt.toISOString(),
  };
}

export function toTenantDto(tenant: Tenant, settings?: TenantSettings | null): TenantDto {
  return {
    id: tenant.id,
    name: tenant.name,
    slug: tenant.slug,
    organizationName: tenant.organizationName,
    status: tenant.status,
    isolationTier: tenant.isolationTier,
    createdAt: tenant.createdAt.toISOString(),
    updatedAt: tenant.updatedAt.toISOString(),
    deletedAt: tenant.deletedAt ? tenant.deletedAt.toISOString() : null,
    ...(settings ? { settings: toTenantSettingsDto(settings) } : {}),
  };
}
