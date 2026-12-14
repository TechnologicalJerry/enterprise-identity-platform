import { DomainRuleError } from '@eip/shared-kernel';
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

export class EntraIdAdapter implements IdentityProviderAdapter {
  public readonly providerType = 'ENTRA_ID' as const;
  public readonly capabilities: ProviderCapabilities = {
    supportsOidcDiscovery: true,
    supportsPkce: true,
    supportsBackchannelLogout: true,
    supportsSamlSlo: true,
    supportsIdpInitiatedSso: false,
    supportsExternalMfaClaims: true,
  };

  public normalizeConfiguration(
    protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): { issuer: string | null; config: IdentityProviderConfig } {
    if (protocol === 'OIDC') {
      const oidc = config as OidcProviderConfig;
      const entraTenantId = oidc.entraTenantId?.trim();
      const discoveryUrl =
        oidc.discoveryUrl ??
        (entraTenantId
          ? `https://login.microsoftonline.com/${entraTenantId}/v2.0/.well-known/openid-configuration`
          : undefined);
      if (!discoveryUrl && (!oidc.authorizationEndpoint || !oidc.tokenEndpoint)) {
        throw new DomainRuleError(
          'Microsoft Entra ID OIDC requires entraTenantId, discoveryUrl, or explicit endpoints',
        );
      }
      const issuer = entraTenantId
        ? `https://login.microsoftonline.com/${entraTenantId}/v2.0`
        : null;
      return {
        issuer,
        config: {
          ...oidc,
          ...(discoveryUrl ? { discoveryUrl } : {}),
          scopes: oidc.scopes.length > 0 ? oidc.scopes : ['openid', 'profile', 'email'],
        },
      };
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
          'email',
          'preferred_username',
          'upn',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
        ],
        displayNameKeys: ['name', 'http://schemas.microsoft.com/identity/claims/displayname'],
        givenNameKeys: [
          'given_name',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
        ],
        familyNameKeys: [
          'family_name',
          'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
        ],
        groupsKeys: ['groups', 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups'],
        defaultEmailVerified: true,
      },
      claimMapping,
    );
  }
}
