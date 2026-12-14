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

export class OktaAdapter implements IdentityProviderAdapter {
  public readonly providerType = 'OKTA' as const;
  public readonly capabilities: ProviderCapabilities = {
    supportsOidcDiscovery: true,
    supportsPkce: true,
    supportsBackchannelLogout: false,
    supportsSamlSlo: true,
    supportsIdpInitiatedSso: true,
    supportsExternalMfaClaims: true,
  };

  public normalizeConfiguration(
    protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): { issuer: string | null; config: IdentityProviderConfig } {
    if (protocol === 'OIDC') {
      const oidc = config as OidcProviderConfig;
      const oktaDomain = oidc.oktaDomain
        ?.trim()
        .replace(/^https?:\/\//, '')
        .replace(/\/+$/, '');
      const authServerId = oidc.oktaAuthServerId?.trim() || 'default';
      const baseIssuer = oktaDomain ? `https://${oktaDomain}/oauth2/${authServerId}` : null;
      const discoveryUrl =
        oidc.discoveryUrl ??
        (baseIssuer ? `${baseIssuer}/.well-known/openid-configuration` : undefined);
      if (!discoveryUrl && (!oidc.authorizationEndpoint || !oidc.tokenEndpoint)) {
        throw new DomainRuleError(
          'Okta OIDC requires oktaDomain, discoveryUrl, or explicit endpoints',
        );
      }
      return {
        issuer: baseIssuer,
        config: {
          ...oidc,
          ...(discoveryUrl ? { discoveryUrl } : {}),
          scopes: oidc.scopes.length > 0 ? oidc.scopes : ['openid', 'profile', 'email', 'groups'],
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
        emailKeys: ['email', 'preferred_username', 'Email'],
        displayNameKeys: ['name', 'displayName'],
        givenNameKeys: ['given_name', 'firstName'],
        familyNameKeys: ['family_name', 'lastName'],
        groupsKeys: ['groups', 'Groups'],
        defaultEmailVerified: true,
      },
      claimMapping,
    );
  }
}
