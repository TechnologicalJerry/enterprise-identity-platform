import { DomainRuleError } from '@eip/shared-kernel';
import type {
  IdentityProviderAdapter,
  NormalizedFederatedClaims,
  ProviderCapabilities,
} from '../../../application/interfaces/provider-adapter.port.js';
import type {
  ClaimMappingConfig,
  IdentityProviderConfig,
  ProviderProtocol,
  SamlProviderConfig,
} from '../../../domain/entities/identity-provider.entity.js';
import { extractClaimsWithMapping } from './claim-extractor.js';

export class AdfsAdapter implements IdentityProviderAdapter {
  public readonly providerType = 'ADFS' as const;
  public readonly capabilities: ProviderCapabilities = {
    supportsOidcDiscovery: false,
    supportsPkce: false,
    supportsBackchannelLogout: false,
    supportsSamlSlo: true,
    supportsIdpInitiatedSso: true,
    supportsExternalMfaClaims: true,
  };

  public normalizeConfiguration(
    protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): { issuer: string | null; config: IdentityProviderConfig } {
    if (protocol !== 'SAML') {
      throw new DomainRuleError('ADFS adapter supports SAML 2.0 protocol');
    }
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
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn',
          'email',
        ],
        displayNameKeys: [
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
          'http://schemas.microsoft.com/identity/claims/displayname',
          'name',
        ],
        givenNameKeys: [
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
          'given_name',
        ],
        familyNameKeys: [
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
          'family_name',
        ],
        groupsKeys: [
          'http://schemas.xmlsoap.org/claims/Group',
          'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
          'groups',
        ],
        defaultEmailVerified: true,
      },
      claimMapping,
    );
  }
}
