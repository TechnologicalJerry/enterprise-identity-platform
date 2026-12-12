import { and, asc, eq, ne } from 'drizzle-orm';
import {
  tenantDomains as tenantDomainsTable,
  tenants as tenantsTable,
  type TenantDatabaseContext,
  type TenantDomainRow,
} from '@eip/database';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { TenantDomain } from '../../domain/entities/domain.entity.js';
import { Tenant } from '../../domain/entities/tenant.entity.js';
import type {
  DomainRepositoryPort,
  VerifiedDomainResolution,
} from '../../domain/repositories/domain.repository.js';
import type {
  DomainVerificationMethod,
  DomainVerificationStatus,
} from '../../domain/value-objects/domain-verification-status.vo.js';
import type { IsolationTier, TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';

function mapDomainRow(row: TenantDomainRow): TenantDomain {
  return TenantDomain.rehydrate({
    id: row.id,
    tenantId: row.tenantId,
    domainName: row.domainName,
    isPrimary: row.isPrimary,
    status: row.status as DomainVerificationStatus,
    verificationMethod: row.verificationMethod as DomainVerificationMethod,
    verificationRecordName: row.verificationRecordName,
    verificationToken: row.verificationToken,
    verificationAttempts: row.verificationAttempts,
    lastCheckedAt: row.lastCheckedAt,
    verifiedAt: row.verifiedAt,
    expiresAt: row.expiresAt,
    nextRevalidationAt: row.nextRevalidationAt,
    failureReason: row.failureReason,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

export class DrizzleDomainRepository implements DomainRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async create(context: TrustedTenantContext, domain: TenantDomain): Promise<void> {
    context.assertMatchesTenant(domain.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(tenantDomainsTable).values({
        id: domain.id,
        tenantId: domain.tenantId,
        domainName: domain.domainName,
        isPrimary: domain.isPrimary,
        status: domain.status,
        verificationMethod: domain.verificationMethod,
        verificationRecordName: domain.verificationRecordName,
        verificationToken: domain.verificationToken,
        verificationAttempts: domain.verificationAttempts,
        lastCheckedAt: domain.lastCheckedAt,
        verifiedAt: domain.verifiedAt,
        expiresAt: domain.expiresAt,
        nextRevalidationAt: domain.nextRevalidationAt,
        failureReason: domain.failureReason,
        createdAt: domain.createdAt,
        updatedAt: domain.updatedAt,
      });
    });
  }

  public async findById(
    context: TrustedTenantContext,
    domainId: string,
  ): Promise<TenantDomain | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(tenantDomainsTable)
        .where(
          and(
            eq(tenantDomainsTable.id, domainId),
            eq(tenantDomainsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapDomainRow(row) : null;
    });
  }

  public async findByDomainName(
    context: TrustedTenantContext,
    domainName: string,
  ): Promise<TenantDomain | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(tenantDomainsTable)
        .where(
          and(
            eq(tenantDomainsTable.domainName, domainName),
            eq(tenantDomainsTable.tenantId, context.tenantId),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapDomainRow(row) : null;
    });
  }

  public async listByTenant(context: TrustedTenantContext): Promise<TenantDomain[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(tenantDomainsTable)
        .where(eq(tenantDomainsTable.tenantId, context.tenantId))
        .orderBy(asc(tenantDomainsTable.domainName));
      return rows.map(mapDomainRow);
    });
  }

  public async update(context: TrustedTenantContext, domain: TenantDomain): Promise<void> {
    context.assertMatchesTenant(domain.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(tenantDomainsTable)
        .set({
          isPrimary: domain.isPrimary,
          status: domain.status,
          verificationToken: domain.verificationToken,
          verificationAttempts: domain.verificationAttempts,
          lastCheckedAt: domain.lastCheckedAt,
          verifiedAt: domain.verifiedAt,
          expiresAt: domain.expiresAt,
          nextRevalidationAt: domain.nextRevalidationAt,
          failureReason: domain.failureReason,
          updatedAt: domain.updatedAt,
        })
        .where(
          and(
            eq(tenantDomainsTable.id, domain.id),
            eq(tenantDomainsTable.tenantId, context.tenantId),
          ),
        );
    });
  }

  public async delete(context: TrustedTenantContext, domainId: string): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(tenantDomainsTable)
        .where(
          and(
            eq(tenantDomainsTable.id, domainId),
            eq(tenantDomainsTable.tenantId, context.tenantId),
          ),
        )
        .returning({ id: tenantDomainsTable.id });
      return deleted.length > 0;
    });
  }

  public async isDomainVerifiedByAnotherTenant(
    domainName: string,
    currentTenantId: string,
  ): Promise<boolean> {
    return this.dbContext.withDomainLookupScope(async (tx) => {
      const rows = await tx
        .select({ id: tenantDomainsTable.id })
        .from(tenantDomainsTable)
        .where(
          and(
            eq(tenantDomainsTable.domainName, domainName),
            eq(tenantDomainsTable.status, 'VERIFIED'),
            ne(tenantDomainsTable.tenantId, currentTenantId),
          ),
        )
        .limit(1);
      return rows.length > 0;
    });
  }

  public async resolveVerifiedDomain(domainName: string): Promise<VerifiedDomainResolution | null> {
    return this.dbContext.withDomainLookupScope(async (tx) => {
      const rows = await tx
        .select({
          domain: tenantDomainsTable,
          tenant: tenantsTable,
        })
        .from(tenantDomainsTable)
        .innerJoin(tenantsTable, eq(tenantDomainsTable.tenantId, tenantsTable.id))
        .where(
          and(
            eq(tenantDomainsTable.domainName, domainName),
            eq(tenantDomainsTable.status, 'VERIFIED'),
            eq(tenantsTable.status, 'ACTIVE'),
          ),
        )
        .limit(1);

      const row = rows[0];
      if (!row) return null;

      return {
        domain: mapDomainRow(row.domain),
        tenant: Tenant.rehydrate({
          id: row.tenant.id,
          name: row.tenant.name,
          slug: row.tenant.slug,
          organizationName: row.tenant.organizationName,
          status: row.tenant.status as TenantStatus,
          isolationTier: row.tenant.isolationTier as IsolationTier,
          createdAt: row.tenant.createdAt,
          updatedAt: row.tenant.updatedAt,
          deletedAt: row.tenant.deletedAt,
        }),
      };
    });
  }

  public async clearPrimaryDomain(
    context: TrustedTenantContext,
    exceptDomainId: string,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(tenantDomainsTable)
        .set({ isPrimary: false, updatedAt: new Date() })
        .where(
          and(
            eq(tenantDomainsTable.tenantId, context.tenantId),
            eq(tenantDomainsTable.isPrimary, true),
            ne(tenantDomainsTable.id, exceptDomainId),
          ),
        );
    });
  }
}
