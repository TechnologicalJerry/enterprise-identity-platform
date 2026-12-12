import { and, count, desc, eq } from 'drizzle-orm';
import {
  tenantSettings as tenantSettingsTable,
  tenants as tenantsTable,
  type TenantDatabaseContext,
  type TenantRow,
  type TenantSettingsRow,
} from '@eip/database';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { TenantSettings, type AuthMethod } from '../../domain/entities/tenant-settings.entity.js';
import { Tenant } from '../../domain/entities/tenant.entity.js';
import type {
  ListTenantsFilter,
  PaginatedTenants,
  TenantRepositoryPort,
} from '../../domain/repositories/tenant.repository.js';
import type { IsolationTier, TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';

function mapTenantRow(row: TenantRow): Tenant {
  return Tenant.rehydrate({
    id: row.id,
    name: row.name,
    slug: row.slug,
    organizationName: row.organizationName,
    status: row.status as TenantStatus,
    isolationTier: row.isolationTier as IsolationTier,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    deletedAt: row.deletedAt,
  });
}

function mapTenantSettingsRow(row: TenantSettingsRow): TenantSettings {
  return TenantSettings.rehydrate(row.id, {
    tenantId: row.tenantId,
    allowLocalAuth: row.allowLocalAuth,
    enforceSso: row.enforceSso,
    requireMfa: row.requireMfa,
    allowedAuthMethods: row.allowedAuthMethods as AuthMethod[],
    sessionTtlSeconds: row.sessionTtlSeconds,
    idleTimeoutSeconds: row.idleTimeoutSeconds,
    jitProvisioningEnabled: row.jitProvisioningEnabled,
    metadata: row.metadata,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

export class DrizzleTenantRepository implements TenantRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async createWithSettings(tenant: Tenant, settings: TenantSettings): Promise<void> {
    await this.dbContext.withPlatformScope(async (tx) => {
      await tx.insert(tenantsTable).values({
        id: tenant.id,
        name: tenant.name,
        slug: tenant.slug,
        organizationName: tenant.organizationName,
        status: tenant.status,
        isolationTier: tenant.isolationTier,
        createdAt: tenant.createdAt,
        updatedAt: tenant.updatedAt,
        deletedAt: tenant.deletedAt,
      });

      await tx.insert(tenantSettingsTable).values({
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
        createdAt: settings.createdAt,
        updatedAt: settings.updatedAt,
      });
    });
  }

  public async findById(context: TrustedTenantContext): Promise<Tenant | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(tenantsTable)
        .where(eq(tenantsTable.id, context.tenantId))
        .limit(1);
      const row = rows[0];
      return row ? mapTenantRow(row) : null;
    });
  }

  public async findByIdPlatform(tenantId: string): Promise<Tenant | null> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx
        .select()
        .from(tenantsTable)
        .where(eq(tenantsTable.id, tenantId))
        .limit(1);
      const row = rows[0];
      return row ? mapTenantRow(row) : null;
    });
  }

  public async findBySlugPlatform(slug: string): Promise<Tenant | null> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx.select().from(tenantsTable).where(eq(tenantsTable.slug, slug)).limit(1);
      const row = rows[0];
      return row ? mapTenantRow(row) : null;
    });
  }

  public async listPlatform(filter: ListTenantsFilter): Promise<PaginatedTenants> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const condition = filter.status ? eq(tenantsTable.status, filter.status) : undefined;
      const offset = (filter.page - 1) * filter.pageSize;

      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(tenantsTable).where(condition),
        tx
          .select()
          .from(tenantsTable)
          .where(condition)
          .orderBy(desc(tenantsTable.createdAt))
          .limit(filter.pageSize)
          .offset(offset),
      ]);

      return {
        items: rows.map(mapTenantRow),
        totalItems: countRows[0]?.value ?? 0,
      };
    });
  }

  public async update(context: TrustedTenantContext, tenant: Tenant): Promise<void> {
    context.assertMatchesTenant(tenant.id);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(tenantsTable)
        .set({
          name: tenant.name,
          organizationName: tenant.organizationName,
          status: tenant.status,
          updatedAt: tenant.updatedAt,
          deletedAt: tenant.deletedAt,
        })
        .where(eq(tenantsTable.id, context.tenantId));
    });
  }

  public async findSettings(context: TrustedTenantContext): Promise<TenantSettings | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(tenantSettingsTable)
        .where(eq(tenantSettingsTable.tenantId, context.tenantId))
        .limit(1);
      const row = rows[0];
      return row ? mapTenantSettingsRow(row) : null;
    });
  }

  public async updateSettings(
    context: TrustedTenantContext,
    settings: TenantSettings,
  ): Promise<void> {
    context.assertMatchesTenant(settings.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(tenantSettingsTable)
        .set({
          allowLocalAuth: settings.allowLocalAuth,
          enforceSso: settings.enforceSso,
          requireMfa: settings.requireMfa,
          allowedAuthMethods: [...settings.allowedAuthMethods],
          sessionTtlSeconds: settings.sessionTtlSeconds,
          idleTimeoutSeconds: settings.idleTimeoutSeconds,
          jitProvisioningEnabled: settings.jitProvisioningEnabled,
          metadata: settings.metadata,
          updatedAt: settings.updatedAt,
        })
        .where(
          and(
            eq(tenantSettingsTable.id, settings.id),
            eq(tenantSettingsTable.tenantId, context.tenantId),
          ),
        );
    });
  }
}
