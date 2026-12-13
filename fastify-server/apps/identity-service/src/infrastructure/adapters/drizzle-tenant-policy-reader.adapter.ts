import { eq } from 'drizzle-orm';
import {
  tenantSettings as tenantSettingsTable,
  tenants as tenantsTable,
  type TenantDatabaseContext,
} from '@eip/database';
import type {
  TenantPolicyReaderPort,
  TenantPolicySnapshot,
} from '../../application/interfaces/tenant-policy-reader.port.js';

export class DrizzleTenantPolicyReader implements TenantPolicyReaderPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async getTenantPolicy(tenantId: string): Promise<TenantPolicySnapshot | null> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx
        .select({
          tenant: tenantsTable,
          settings: tenantSettingsTable,
        })
        .from(tenantsTable)
        .innerJoin(tenantSettingsTable, eq(tenantsTable.id, tenantSettingsTable.tenantId))
        .where(eq(tenantsTable.id, tenantId))
        .limit(1);

      const row = rows[0];
      if (!row) return null;

      return {
        tenantId: row.tenant.id,
        slug: row.tenant.slug,
        status: row.tenant.status as TenantPolicySnapshot['status'],
        allowLocalAuth: row.settings.allowLocalAuth,
        enforceSso: row.settings.enforceSso,
        requireMfa: row.settings.requireMfa,
        allowedAuthMethods: row.settings.allowedAuthMethods as ('LOCAL' | 'OIDC' | 'SAML')[],
        sessionTtlSeconds: row.settings.sessionTtlSeconds,
        idleTimeoutSeconds: row.settings.idleTimeoutSeconds,
        jitProvisioningEnabled: row.settings.jitProvisioningEnabled,
      };
    });
  }

  public async getTenantPolicyBySlug(slug: string): Promise<TenantPolicySnapshot | null> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx
        .select({
          tenant: tenantsTable,
          settings: tenantSettingsTable,
        })
        .from(tenantsTable)
        .innerJoin(tenantSettingsTable, eq(tenantsTable.id, tenantSettingsTable.tenantId))
        .where(eq(tenantsTable.slug, slug))
        .limit(1);

      const row = rows[0];
      if (!row) return null;

      return {
        tenantId: row.tenant.id,
        slug: row.tenant.slug,
        status: row.tenant.status as TenantPolicySnapshot['status'],
        allowLocalAuth: row.settings.allowLocalAuth,
        enforceSso: row.settings.enforceSso,
        requireMfa: row.settings.requireMfa,
        allowedAuthMethods: row.settings.allowedAuthMethods as ('LOCAL' | 'OIDC' | 'SAML')[],
        sessionTtlSeconds: row.settings.sessionTtlSeconds,
        idleTimeoutSeconds: row.settings.idleTimeoutSeconds,
        jitProvisioningEnabled: row.settings.jitProvisioningEnabled,
      };
    });
  }
}
