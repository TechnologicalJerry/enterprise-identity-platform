import type {
  IdentityProviderAdapter,
  NormalizedFederatedClaims,
  ProviderCapabilities,
} from '../../../application/interfaces/provider-adapter.port.js';
import type {
  ClaimMappingConfig,
  IdentityProviderConfig,
  OidcProviderConfig,
  ProviderProtocol,
  SamlProviderConfig,
} from '../../../domain/entities/identity-provider.entity.js';
import { extractClaimsWithMapping } from './claim-extractor.js';

export class GenericOidcAdapter implements IdentityProviderAdapter {
  public readonly providerType = 'GENERIC_OIDC' as const;
  public readonly capabilities: ProviderCapabilities = {
    supportsOidcDiscovery: true,
    supportsPkce: true,
    supportsBackchannelLogout: true,
    supportsSamlSlo: false,
    supportsIdpInitiatedSso: false,
    supportsExternalMfaClaims: true,
  };

  public normalizeConfiguration(
    _protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): { issuer: string | null; config: IdentityProviderConfig } {
    const oidc = config as OidcProviderConfig;
    return {
      issuer: oidc.discoveryUrl ?? null,
      config: {
        ...oidc,
        scopes: oidc.scopes.length > 0 ? oidc.scopes : ['openid', 'profile', 'email'],
      },
    };
  }

  public extractNormalizedClaims(
    rawClaims: Record<string, unknown>,
    claimMapping?: ClaimMappingConfig,
  ): NormalizedFederatedClaims {
    return extractClaimsWithMapping(
      rawClaims,
      {
        emailKeys: ['email', 'preferred_username'],
        displayNameKeys: ['name'],
        givenNameKeys: ['given_name'],
        familyNameKeys: ['family_name'],
        groupsKeys: ['groups'],
        defaultEmailVerified: false,
      },
      claimMapping,
    );
  }
}

export class GenericSamlAdapter implements IdentityProviderAdapter {
  public readonly providerType = 'GENERIC_SAML' as const;
  public readonly capabilities: ProviderCapabilities = {
    supportsOidcDiscovery: false,
    supportsPkce: false,
    supportsBackchannelLogout: false,
    supportsSamlSlo: true,
    supportsIdpInitiatedSso: true,
    supportsExternalMfaClaims: true,
  };

  public normalizeConfiguration(
    _protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): { issuer: string | null; config: IdentityProviderConfig } {
    const saml = config as SamlProviderConfig;
    return {
      issuer: saml.idpEntityId ?? null,
      config: saml,
    };
  }

  public extractNormalizedClaims(
    rawClaims: Record<string, unknown>,
    claimMapping?: ClaimMappingConfig,
  ): NormalizedFederatedClaims {
    return extractClaimsWithMapping(
      rawClaims,
      {
        emailKeys: [
          'email',
          'mail',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
        ],
        displayNameKeys: ['displayName', 'name'],
        givenNameKeys: [
          'givenName',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
        ],
        familyNameKeys: [
          'sn',
          'surname',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
        ],
        groupsKeys: ['groups', 'memberOf'],
        defaultEmailVerified: true,
      },
      claimMapping,
    );
  }
}
