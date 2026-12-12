import type { TenantDatabaseContext } from '@eip/database';
import type { DnsResolverPort } from '../../application/interfaces/dns-resolver.port.js';
import type { TokenGeneratorPort } from '../../application/interfaces/token-generator.port.js';
import { CreateTenantUseCase } from '../../application/use-cases/create-tenant.use-case.js';
import { DeleteDomainUseCase } from '../../application/use-cases/delete-domain.use-case.js';
import { GetTenantUseCase } from '../../application/use-cases/get-tenant.use-case.js';
import { ListTenantDomainsUseCase } from '../../application/use-cases/list-tenant-domains.use-case.js';
import { ListTenantsUseCase } from '../../application/use-cases/list-tenants.use-case.js';
import { RegenerateDomainChallengeUseCase } from '../../application/use-cases/regenerate-domain-challenge.use-case.js';
import { RegisterDomainUseCase } from '../../application/use-cases/register-domain.use-case.js';
import { ResolveVerifiedDomainUseCase } from '../../application/use-cases/resolve-verified-domain.use-case.js';
import { RevalidateDomainUseCase } from '../../application/use-cases/revalidate-domain.use-case.js';
import { TransitionTenantStatusUseCase } from '../../application/use-cases/transition-tenant-status.use-case.js';
import { UpdateTenantSettingsUseCase } from '../../application/use-cases/update-tenant-settings.use-case.js';
import { UpdateTenantUseCase } from '../../application/use-cases/update-tenant.use-case.js';
import { VerifyDomainUseCase } from '../../application/use-cases/verify-domain.use-case.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import { CryptoTokenGeneratorAdapter } from '../adapters/crypto-token-generator.adapter.js';
import { NodeDnsResolverAdapter } from '../adapters/node-dns-resolver.adapter.js';
import { DrizzleDomainRepository } from '../repositories/drizzle-domain.repository.js';
import { DrizzleTenantRepository } from '../repositories/drizzle-tenant.repository.js';

export interface TenantServiceContainerDeps {
  readonly dbContext: TenantDatabaseContext;
  readonly dnsResolver?: DnsResolverPort | undefined;
  readonly tokenGenerator?: TokenGeneratorPort | undefined;
  readonly domainVerificationExpiryHours: number;
  readonly domainRevalidationIntervalDays: number;
  readonly dnsResolverTimeoutMs: number;
}

export interface TenantServiceContainer {
  readonly tenantRepository: TenantRepositoryPort;
  readonly domainRepository: DomainRepositoryPort;
  readonly createTenantUseCase: CreateTenantUseCase;
  readonly getTenantUseCase: GetTenantUseCase;
  readonly listTenantsUseCase: ListTenantsUseCase;
  readonly updateTenantUseCase: UpdateTenantUseCase;
  readonly transitionTenantStatusUseCase: TransitionTenantStatusUseCase;
  readonly updateTenantSettingsUseCase: UpdateTenantSettingsUseCase;
  readonly registerDomainUseCase: RegisterDomainUseCase;
  readonly verifyDomainUseCase: VerifyDomainUseCase;
  readonly revalidateDomainUseCase: RevalidateDomainUseCase;
  readonly regenerateDomainChallengeUseCase: RegenerateDomainChallengeUseCase;
  readonly listTenantDomainsUseCase: ListTenantDomainsUseCase;
  readonly resolveVerifiedDomainUseCase: ResolveVerifiedDomainUseCase;
  readonly deleteDomainUseCase: DeleteDomainUseCase;
}

export function createTenantServiceContainer(
  deps: TenantServiceContainerDeps,
): TenantServiceContainer {
  const tenantRepository = new DrizzleTenantRepository(deps.dbContext);
  const domainRepository = new DrizzleDomainRepository(deps.dbContext);
  const dnsResolver = deps.dnsResolver ?? new NodeDnsResolverAdapter(deps.dnsResolverTimeoutMs);
  const tokenGenerator = deps.tokenGenerator ?? new CryptoTokenGeneratorAdapter();

  return {
    tenantRepository,
    domainRepository,
    createTenantUseCase: new CreateTenantUseCase(tenantRepository, tokenGenerator),
    getTenantUseCase: new GetTenantUseCase(tenantRepository),
    listTenantsUseCase: new ListTenantsUseCase(tenantRepository),
    updateTenantUseCase: new UpdateTenantUseCase(tenantRepository, tokenGenerator),
    transitionTenantStatusUseCase: new TransitionTenantStatusUseCase(
      tenantRepository,
      tokenGenerator,
    ),
    updateTenantSettingsUseCase: new UpdateTenantSettingsUseCase(tenantRepository),
    registerDomainUseCase: new RegisterDomainUseCase(
      tenantRepository,
      domainRepository,
      tokenGenerator,
      deps.domainVerificationExpiryHours,
    ),
    verifyDomainUseCase: new VerifyDomainUseCase(
      tenantRepository,
      domainRepository,
      dnsResolver,
      tokenGenerator,
      deps.domainRevalidationIntervalDays,
    ),
    revalidateDomainUseCase: new RevalidateDomainUseCase(
      domainRepository,
      dnsResolver,
      tokenGenerator,
      deps.domainRevalidationIntervalDays,
    ),
    regenerateDomainChallengeUseCase: new RegenerateDomainChallengeUseCase(
      domainRepository,
      tokenGenerator,
      deps.domainVerificationExpiryHours,
    ),
    listTenantDomainsUseCase: new ListTenantDomainsUseCase(domainRepository),
    resolveVerifiedDomainUseCase: new ResolveVerifiedDomainUseCase(domainRepository),
    deleteDomainUseCase: new DeleteDomainUseCase(domainRepository),
  };
}
