import type {
  ClaimMappingConfig,
  IdentityProviderConfig,
  ProviderProtocol,
  ProviderType,
} from '../../domain/entities/identity-provider.entity.js';

export interface ProviderCapabilities {
  readonly supportsOidcDiscovery: boolean;
  readonly supportsPkce: boolean;
  readonly supportsBackchannelLogout: boolean;
  readonly supportsSamlSlo: boolean;
  readonly supportsIdpInitiatedSso: boolean;
  readonly supportsExternalMfaClaims: boolean;
}

export interface NormalizedFederatedClaims {
  readonly subject: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName: string | null;
  readonly givenName: string | null;
  readonly familyName: string | null;
  readonly groups: string[];
  readonly mfaVerified: boolean;
  readonly rawAttributes: Record<string, unknown>;
}

export interface IdentityProviderAdapter {
  readonly providerType: ProviderType;
  readonly capabilities: ProviderCapabilities;

  normalizeConfiguration(
    protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): {
    issuer: string | null;
    config: IdentityProviderConfig;
  };

  extractNormalizedClaims(
    rawClaims: Record<string, unknown>,
    claimMapping?: ClaimMappingConfig,
  ): NormalizedFederatedClaims;
}
