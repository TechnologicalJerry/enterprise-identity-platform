import { TrustedTenantContext } from '@eip/tenant-context';
import { InMemoryDnsResolver } from '@eip/testing';
import { describe, expect, it } from 'vitest';
import type { TenantSettings } from '../../domain/entities/tenant-settings.entity.js';
import type { Tenant } from '../../domain/entities/tenant.entity.js';
import type { TenantDomain } from '../../domain/entities/domain.entity.js';
import type {
  DomainRepositoryPort,
  VerifiedDomainResolution,
} from '../../domain/repositories/domain.repository.js';
import type {
  ListTenantsFilter,
  PaginatedTenants,
  TenantRepositoryPort,
} from '../../domain/repositories/tenant.repository.js';
import { CryptoTokenGeneratorAdapter } from '../../infrastructure/adapters/crypto-token-generator.adapter.js';
import { CreateTenantUseCase } from '../use-cases/create-tenant.use-case.js';
import { RegisterDomainUseCase } from '../use-cases/register-domain.use-case.js';
import { ResolveVerifiedDomainUseCase } from '../use-cases/resolve-verified-domain.use-case.js';
import { RevalidateDomainUseCase } from '../use-cases/revalidate-domain.use-case.js';
import { TransitionTenantStatusUseCase } from '../use-cases/transition-tenant-status.use-case.js';
import { UpdateTenantSettingsUseCase } from '../use-cases/update-tenant-settings.use-case.js';
import { VerifyDomainUseCase } from '../use-cases/verify-domain.use-case.js';

class InMemoryTenantRepo implements TenantRepositoryPort {
  public readonly tenants = new Map<string, Tenant>();
  public readonly settings = new Map<string, TenantSettings>();

  public async createWithSettings(tenant: Tenant, settings: TenantSettings): Promise<void> {
    this.tenants.set(tenant.id, tenant);
    this.settings.set(tenant.id, settings);
  }
  public async findById(context: TrustedTenantContext): Promise<Tenant | null> {
    return this.tenants.get(context.tenantId) ?? null;
  }
  public async findByIdPlatform(tenantId: string): Promise<Tenant | null> {
    return this.tenants.get(tenantId) ?? null;
  }
  public async findBySlugPlatform(slug: string): Promise<Tenant | null> {
    for (const t of this.tenants.values()) {
      if (t.slug === slug) return t;
    }
    return null;
  }
  public async listPlatform(filter: ListTenantsFilter): Promise<PaginatedTenants> {
    const all = [...this.tenants.values()].filter((t) =>
      filter.status ? t.status === filter.status : true,
    );
    return { items: all, totalItems: all.length };
  }
  public async update(context: TrustedTenantContext, tenant: Tenant): Promise<void> {
    context.assertMatchesTenant(tenant.id);
    this.tenants.set(tenant.id, tenant);
  }
  public async findSettings(context: TrustedTenantContext): Promise<TenantSettings | null> {
    return this.settings.get(context.tenantId) ?? null;
  }
  public async updateSettings(
    context: TrustedTenantContext,
    settings: TenantSettings,
  ): Promise<void> {
    context.assertMatchesTenant(settings.tenantId);
    this.settings.set(settings.tenantId, settings);
  }
}

class InMemoryDomainRepo implements DomainRepositoryPort {
  public readonly domains = new Map<string, TenantDomain>();
  public constructor(private readonly tenantRepo: InMemoryTenantRepo) {}

  public async create(context: TrustedTenantContext, domain: TenantDomain): Promise<void> {
    context.assertMatchesTenant(domain.tenantId);
    this.domains.set(domain.id, domain);
  }
  public async findById(
    context: TrustedTenantContext,
    domainId: string,
  ): Promise<TenantDomain | null> {
    const d = this.domains.get(domainId);
    return d && d.tenantId === context.tenantId ? d : null;
  }
  public async findByDomainName(
    context: TrustedTenantContext,
    domainName: string,
  ): Promise<TenantDomain | null> {
    for (const d of this.domains.values()) {
      if (d.tenantId === context.tenantId && d.domainName === domainName) return d;
    }
    return null;
  }
  public async listByTenant(context: TrustedTenantContext): Promise<TenantDomain[]> {
    return [...this.domains.values()].filter((d) => d.tenantId === context.tenantId);
  }
  public async update(context: TrustedTenantContext, domain: TenantDomain): Promise<void> {
    context.assertMatchesTenant(domain.tenantId);
    this.domains.set(domain.id, domain);
  }
  public async delete(context: TrustedTenantContext, domainId: string): Promise<boolean> {
    const d = this.domains.get(domainId);
    if (!d || d.tenantId !== context.tenantId) return false;
    return this.domains.delete(domainId);
  }
  public async isDomainVerifiedByAnotherTenant(
    domainName: string,
    currentTenantId: string,
  ): Promise<boolean> {
    for (const d of this.domains.values()) {
      if (
        d.domainName === domainName &&
        d.status === 'VERIFIED' &&
        d.tenantId !== currentTenantId
      ) {
        return true;
      }
    }
    return false;
  }
  public async resolveVerifiedDomain(domainName: string): Promise<VerifiedDomainResolution | null> {
    for (const d of this.domains.values()) {
      if (d.domainName === domainName && d.status === 'VERIFIED') {
        const tenant = this.tenantRepo.tenants.get(d.tenantId);
        if (tenant && tenant.status === 'ACTIVE') {
          return { tenant, domain: d };
        }
      }
    }
    return null;
  }
  public async clearPrimaryDomain(
    context: TrustedTenantContext,
    exceptDomainId: string,
  ): Promise<void> {
    for (const d of this.domains.values()) {
      if (d.tenantId === context.tenantId && d.id !== exceptDomainId && d.isPrimary) {
        d.setPrimary(false);
      }
    }
  }
}

describe('Tenant & Domain Application Use Cases', () => {
  it('runs end-to-end tenant creation, domain DNS TXT verification, resolution, and revalidation', async () => {
    const tenantRepo = new InMemoryTenantRepo();
    const domainRepo = new InMemoryDomainRepo(tenantRepo);
    const dnsResolver = new InMemoryDnsResolver();
    const tokenGenerator = new CryptoTokenGeneratorAdapter();

    const createTenant = new CreateTenantUseCase(tenantRepo, tokenGenerator);
    const updateSettings = new UpdateTenantSettingsUseCase(tenantRepo);
    const transitionStatus = new TransitionTenantStatusUseCase(tenantRepo, tokenGenerator);
    const registerDomain = new RegisterDomainUseCase(tenantRepo, domainRepo, tokenGenerator, 168);
    const verifyDomain = new VerifyDomainUseCase(
      tenantRepo,
      domainRepo,
      {
        resolveTxtRecords: async (hostname) => ({
          records: await dnsResolver.resolveTxt(hostname),
        }),
      },
      tokenGenerator,
      30,
    );
    const revalidateDomain = new RevalidateDomainUseCase(
      domainRepo,
      {
        resolveTxtRecords: async (hostname) => ({
          records: await dnsResolver.resolveTxt(hostname),
        }),
      },
      tokenGenerator,
      30,
    );
    const resolveDomain = new ResolveVerifiedDomainUseCase(domainRepo);

    const created = await createTenant.execute({
      name: 'Contoso Enterprise',
      slug: 'contoso',
      organizationName: 'Contoso Ltd.',
    });
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: created.id,
      source: 'platform_admin',
      correlationId: 'corr-1',
    });

    const updatedSettings = await updateSettings.execute(ctx, {
      allowLocalAuth: false,
      enforceSso: true,
      allowedAuthMethods: ['OIDC'],
    });
    expect(updatedSettings.enforceSso).toBe(true);

    const registered = await registerDomain.execute(ctx, { domainName: 'contoso.com' });
    expect(registered.status).toBe('PENDING');

    // Unverified domain must NOT resolve
    await expect(resolveDomain.execute({ email: 'alice@contoso.com' })).rejects.toThrow();

    // Publish TXT record and verify
    dnsResolver.setTxtRecords(registered.verificationRecordName, [registered.expectedTxtValue]);
    const verified = await verifyDomain.execute(ctx, {
      domainId: registered.id,
      setAsPrimary: true,
    });
    expect(verified.status).toBe('VERIFIED');
    expect(verified.isPrimary).toBe(true);

    // Verified domain resolves for active tenant
    const resolved = await resolveDomain.execute({ email: 'alice@contoso.com' });
    expect(resolved.tenantId).toBe(created.id);
    expect(resolved.domainName).toBe('contoso.com');

    // Suspending tenant blocks domain resolution
    await transitionStatus.execute(ctx, { status: 'SUSPENDED', reason: 'Security review' });
    await expect(resolveDomain.execute({ domain: 'contoso.com' })).rejects.toThrow();

    // Reactivate tenant and remove TXT record -> revalidation revokes ownership
    await transitionStatus.execute(ctx, { status: 'ACTIVE' });
    dnsResolver.clearTxtRecords(registered.verificationRecordName);
    const revalidated = await revalidateDomain.execute(ctx, registered.id);
    expect(revalidated.status).toBe('REVOKED');
  });
});
