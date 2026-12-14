import { and, asc, eq, inArray, ne } from 'drizzle-orm';
import {
  identityProviderDomains as idpDomainsTable,
  identityProviders as idpTable,
  tenantDomains as tenantDomainsTable,
  tenantSettings as tenantSettingsTable,
  tenants as tenantsTable,
  type IdentityProviderRow,
  type TenantDatabaseContext,
} from '@eip/database';
import { generateUuid } from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  IdentityProvider,
  type IdentityProviderConfig,
  type ProviderProtocol,
  type ProviderType,
} from '../../domain/entities/identity-provider.entity.js';
import type {
  IdentityProviderRepositoryPort,
  ResolvedTenantProviderContext,
} from '../../domain/repositories/identity-provider.repository.js';

function mapProviderRow(row: IdentityProviderRow): IdentityProvider {
  return IdentityProvider.rehydrate(row.id, {
    tenantId: row.tenantId,
    name: row.name,
    providerType: row.providerType as ProviderType,
    protocol: row.protocol as ProviderProtocol,
    enabled: row.enabled,
    isDefault: row.isDefault,
    issuer: row.issuer,
    config: row.config as unknown as IdentityProviderConfig,
    secretRef: row.secretRef,
    lastValidatedAt: row.lastValidatedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

export class DrizzleIdentityProviderRepository implements IdentityProviderRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async create(
    context: TrustedTenantContext,
    provider: IdentityProvider,
    domainIds: readonly string[],
  ): Promise<void> {
    context.assertMatchesTenant(provider.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(idpTable).values({
        id: provider.id,
        tenantId: provider.tenantId,
        name: provider.name,
        providerType: provider.providerType,
        protocol: provider.protocol,
        enabled: provider.enabled,
        isDefault: provider.isDefault,
        issuer: provider.issuer,
        config: provider.config as unknown as Record<string, unknown>,
        secretRef: provider.secretRef,
        lastValidatedAt: provider.lastValidatedAt,
        createdAt: provider.createdAt,
        updatedAt: provider.updatedAt,
      });

      if (domainIds.length > 0) {
        await tx.insert(idpDomainsTable).values(
          domainIds.map((domainId) => ({
            id: generateUuid(),
            tenantId: provider.tenantId,
            providerId: provider.id,
            domainId,
          })),
        );
      }
    });
  }

  public async findById(
    context: TrustedTenantContext,
    providerId: string,
  ): Promise<IdentityProvider | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(idpTable)
        .where(and(eq(idpTable.id, providerId), eq(idpTable.tenantId, context.tenantId)))
        .limit(1);
      const row = rows[0];
      return row ? mapProviderRow(row) : null;
    });
  }

  public async findByIdPlatform(providerId: string): Promise<IdentityProvider | null> {
    return this.dbContext.withPlatformScope(async (tx) => {
      const rows = await tx.select().from(idpTable).where(eq(idpTable.id, providerId)).limit(1);
      const row = rows[0];
      return row ? mapProviderRow(row) : null;
    });
  }

  public async listByTenant(context: TrustedTenantContext): Promise<IdentityProvider[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(idpTable)
        .where(eq(idpTable.tenantId, context.tenantId))
        .orderBy(asc(idpTable.name));
      return rows.map(mapProviderRow);
    });
  }

  public async update(
    context: TrustedTenantContext,
    provider: IdentityProvider,
    domainIds?: readonly string[],
  ): Promise<void> {
    context.assertMatchesTenant(provider.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(idpTable)
        .set({
          name: provider.name,
          enabled: provider.enabled,
          isDefault: provider.isDefault,
          issuer: provider.issuer,
          config: provider.config as unknown as Record<string, unknown>,
          secretRef: provider.secretRef,
          lastValidatedAt: provider.lastValidatedAt,
          updatedAt: provider.updatedAt,
        })
        .where(and(eq(idpTable.id, provider.id), eq(idpTable.tenantId, context.tenantId)));

      if (domainIds !== undefined) {
        await tx
          .delete(idpDomainsTable)
          .where(
            and(
              eq(idpDomainsTable.tenantId, context.tenantId),
              eq(idpDomainsTable.providerId, provider.id),
            ),
          );

        if (domainIds.length > 0) {
          await tx.insert(idpDomainsTable).values(
            domainIds.map((domainId) => ({
              id: generateUuid(),
              tenantId: context.tenantId,
              providerId: provider.id,
              domainId,
            })),
          );
        }
      }
    });
  }

  public async delete(context: TrustedTenantContext, providerId: string): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(idpTable)
        .where(and(eq(idpTable.id, providerId), eq(idpTable.tenantId, context.tenantId)))
        .returning({ id: idpTable.id });
      return deleted.length > 0;
    });
  }

  public async clearDefaultProvider(
    context: TrustedTenantContext,
    exceptProviderId: string,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(idpTable)
        .set({ isDefault: false, updatedAt: new Date() })
        .where(
          and(
            eq(idpTable.tenantId, context.tenantId),
            eq(idpTable.isDefault, true),
            ne(idpTable.id, exceptProviderId),
          ),
        );
    });
  }

  public async listDomainIdsByProvider(
    context: TrustedTenantContext,
    providerId: string,
  ): Promise<string[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select({ domainId: idpDomainsTable.domainId })
        .from(idpDomainsTable)
        .where(
          and(
            eq(idpDomainsTable.tenantId, context.tenantId),
            eq(idpDomainsTable.providerId, providerId),
          ),
        );
      return rows.map((r) => r.domainId);
    });
  }

  public async verifyDomainsBelongToTenant(
    context: TrustedTenantContext,
    domainIds: readonly string[],
  ): Promise<boolean> {
    if (domainIds.length === 0) return true;
    const uniqueIds = [...new Set(domainIds)];
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select({ id: tenantDomainsTable.id })
        .from(tenantDomainsTable)
        .where(
          and(
            eq(tenantDomainsTable.tenantId, context.tenantId),
            eq(tenantDomainsTable.status, 'VERIFIED'),
            inArray(tenantDomainsTable.id, uniqueIds),
          ),
        );
      return rows.length === uniqueIds.length;
    });
  }

  public async resolveEnabledProviderForDomain(
    domainName: string,
  ): Promise<ResolvedTenantProviderContext | null> {
    return this.dbContext.withDomainLookupScope(async (tx) => {
      const domainRows = await tx
        .select({
          domainId: tenantDomainsTable.id,
          tenantId: tenantsTable.id,
          tenantSlug: tenantsTable.slug,
          tenantStatus: tenantsTable.status,
          allowLocalAuth: tenantSettingsTable.allowLocalAuth,
          enforceSso: tenantSettingsTable.enforceSso,
          requireMfa: tenantSettingsTable.requireMfa,
          allowedAuthMethods: tenantSettingsTable.allowedAuthMethods,
        })
        .from(tenantDomainsTable)
        .innerJoin(tenantsTable, eq(tenantDomainsTable.tenantId, tenantsTable.id))
        .innerJoin(tenantSettingsTable, eq(tenantsTable.id, tenantSettingsTable.tenantId))
        .where(
          and(
            eq(tenantDomainsTable.domainName, domainName),
            eq(tenantDomainsTable.status, 'VERIFIED'),
          ),
        )
        .limit(1);

      const match = domainRows[0];
      if (!match) return null;

      // 1. Prefer provider explicitly bound to this verified domain
      const boundRows = await tx
        .select({ provider: idpTable })
        .from(idpDomainsTable)
        .innerJoin(idpTable, eq(idpDomainsTable.providerId, idpTable.id))
        .where(
          and(
            eq(idpDomainsTable.tenantId, match.tenantId),
            eq(idpDomainsTable.domainId, match.domainId),
            eq(idpTable.enabled, true),
          ),
        )
        .limit(1);

      let providerRow = boundRows[0]?.provider;

      // 2. Fallback to tenant's default enabled provider
      if (!providerRow) {
        const defaultRows = await tx
          .select()
          .from(idpTable)
          .where(
            and(
              eq(idpTable.tenantId, match.tenantId),
              eq(idpTable.enabled, true),
              eq(idpTable.isDefault, true),
            ),
          )
          .limit(1);
        providerRow = defaultRows[0];
      }

      return {
        tenantId: match.tenantId,
        tenantSlug: match.tenantSlug,
        tenantStatus: match.tenantStatus as ResolvedTenantProviderContext['tenantStatus'],
        allowLocalAuth: match.allowLocalAuth,
        enforceSso: match.enforceSso,
        requireMfa: match.requireMfa,
        allowedAuthMethods: match.allowedAuthMethods as ('LOCAL' | 'OIDC' | 'SAML')[],
        provider: providerRow ? mapProviderRow(providerRow) : null,
      };
    });
  }
}
