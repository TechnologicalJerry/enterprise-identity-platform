import type { TrustedTenantContext } from '@eip/tenant-context';
import type { IdentityProvider } from '../entities/identity-provider.entity.js';

export interface ResolvedTenantProviderContext {
  readonly tenantId: string;
  readonly tenantSlug: string;
  readonly tenantStatus: 'PROVISIONING' | 'ACTIVE' | 'SUSPENDED' | 'DELETED';
  readonly allowLocalAuth: boolean;
  readonly enforceSso: boolean;
  readonly requireMfa: boolean;
  readonly allowedAuthMethods: readonly ('LOCAL' | 'OIDC' | 'SAML')[];
  readonly provider: IdentityProvider | null;
}

export interface IdentityProviderRepositoryPort {
  create(
    context: TrustedTenantContext,
    provider: IdentityProvider,
    domainIds: readonly string[],
  ): Promise<void>;
  findById(context: TrustedTenantContext, providerId: string): Promise<IdentityProvider | null>;
  findByIdPlatform(providerId: string): Promise<IdentityProvider | null>;
  listByTenant(context: TrustedTenantContext): Promise<IdentityProvider[]>;
  update(
    context: TrustedTenantContext,
    provider: IdentityProvider,
    domainIds?: readonly string[],
  ): Promise<void>;
  delete(context: TrustedTenantContext, providerId: string): Promise<boolean>;
  clearDefaultProvider(context: TrustedTenantContext, exceptProviderId: string): Promise<void>;
  listDomainIdsByProvider(context: TrustedTenantContext, providerId: string): Promise<string[]>;
  verifyDomainsBelongToTenant(
    context: TrustedTenantContext,
    domainIds: readonly string[],
  ): Promise<boolean>;
  resolveEnabledProviderForDomain(
    domainName: string,
  ): Promise<ResolvedTenantProviderContext | null>;
}
