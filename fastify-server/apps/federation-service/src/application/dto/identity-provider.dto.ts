import type {
  IdentityProvider,
  IdentityProviderConfig,
  ProviderProtocol,
  ProviderType,
} from '../../domain/entities/identity-provider.entity.js';

export interface IdentityProviderDto {
  readonly id: string;
  readonly tenantId: string;
  readonly name: string;
  readonly providerType: ProviderType;
  readonly protocol: ProviderProtocol;
  readonly enabled: boolean;
  readonly isDefault: boolean;
  readonly issuer: string | null;
  readonly config: IdentityProviderConfig;
  readonly domainIds: readonly string[];
  readonly hasStoredSecrets: boolean;
  readonly lastValidatedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export function toIdentityProviderDto(
  provider: IdentityProvider,
  domainIds: readonly string[],
): IdentityProviderDto {
  return {
    id: provider.id,
    tenantId: provider.tenantId,
    name: provider.name,
    providerType: provider.providerType,
    protocol: provider.protocol,
    enabled: provider.enabled,
    isDefault: provider.isDefault,
    issuer: provider.issuer,
    config: provider.config,
    domainIds,
    hasStoredSecrets: provider.secretRef !== null,
    lastValidatedAt: provider.lastValidatedAt ? provider.lastValidatedAt.toISOString() : null,
    createdAt: provider.createdAt.toISOString(),
    updatedAt: provider.updatedAt.toISOString(),
  };
}
