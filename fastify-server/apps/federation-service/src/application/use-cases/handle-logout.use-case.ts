import type { SecretsManagerPort } from '@eip/security';
import { ForbiddenError, NotFoundError } from '@eip/shared-kernel';
import type {
  OidcProviderConfig,
  SamlProviderConfig,
} from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import type { FederatedLoginBridgePort } from '../interfaces/federated-login.port.js';
import type { OidcProtocolPort } from '../interfaces/oidc-protocol.port.js';
import type { SamlProtocolPort } from '../interfaces/saml-protocol.port.js';

export class HandleFederatedMetadataAndLogoutUseCase {
  public constructor(
    private readonly providerRepo: IdentityProviderRepositoryPort,
    private readonly secretsManager: SecretsManagerPort,
    private readonly oidcProtocol: OidcProtocolPort,
    private readonly samlProtocol: SamlProtocolPort,
    private readonly loginBridge: FederatedLoginBridgePort,
  ) {}

  public async getSamlSpMetadata(providerId: string): Promise<string> {
    const provider = await this.providerRepo.findByIdPlatform(providerId);
    if (!provider || provider.protocol !== 'SAML') {
      throw new NotFoundError('SAML IdentityProvider', providerId);
    }
    const samlConfig = provider.config as SamlProviderConfig;
    const secrets = provider.secretRef
      ? await this.secretsManager.readSecret(provider.secretRef)
      : null;

    return this.samlProtocol.generateSpMetadata({
      config: samlConfig,
      spSigningCertPem: secrets?.['samlSigningCertPem'],
    });
  }

  public async buildOidcLogoutUrl(params: {
    providerId: string;
    postLogoutRedirectUri?: string | undefined;
    idTokenHint?: string | undefined;
    state?: string | undefined;
  }): Promise<string | null> {
    const provider = await this.providerRepo.findByIdPlatform(params.providerId);
    if (!provider || provider.protocol !== 'OIDC') {
      throw new NotFoundError('OIDC IdentityProvider', params.providerId);
    }
    return this.oidcProtocol.buildEndSessionUrl({
      config: provider.config as OidcProviderConfig,
      postLogoutRedirectUri: params.postLogoutRedirectUri,
      idTokenHint: params.idTokenHint,
      state: params.state,
    });
  }

  public async handleOidcBackchannelLogout(params: {
    providerId: string;
    logoutToken: string;
    correlationId: string;
  }): Promise<{ revokedSessions: number }> {
    const provider = await this.providerRepo.findByIdPlatform(params.providerId);
    if (!provider || !provider.enabled || provider.protocol !== 'OIDC') {
      throw new ForbiddenError('OIDC identity provider is unavailable');
    }

    const oidcConfig = provider.config as OidcProviderConfig;
    const expectedIssuer = provider.issuer ?? oidcConfig.discoveryUrl ?? '';
    const verified = await this.oidcProtocol.verifyBackchannelLogoutToken({
      config: oidcConfig,
      expectedIssuer,
      logoutToken: params.logoutToken,
    });

    if (!verified.subject) {
      return { revokedSessions: 0 };
    }

    const revokedSessions = await this.loginBridge.revokeSessionsByProviderSubject({
      tenantId: provider.tenantId,
      providerId: provider.id,
      subject: verified.subject,
      correlationId: params.correlationId,
      reason: 'OIDC back-channel logout',
    });

    return { revokedSessions };
  }

  public async handleSamlSlo(params: {
    providerId: string;
    originalQuery?: string | undefined;
    body?: Record<string, string> | undefined;
    correlationId: string;
  }): Promise<{ loggedOut: boolean; revokedSessions: number; relayState?: string | undefined }> {
    const provider = await this.providerRepo.findByIdPlatform(params.providerId);
    if (!provider || provider.protocol !== 'SAML') {
      throw new NotFoundError('SAML IdentityProvider', params.providerId);
    }

    const result = await this.samlProtocol.validateLogoutRequestOrResponse({
      config: provider.config as SamlProviderConfig,
      originalQuery: params.originalQuery,
      body: params.body,
    });

    let revokedSessions = 0;
    if (result.nameId) {
      revokedSessions = await this.loginBridge.revokeSessionsByProviderSubject({
        tenantId: provider.tenantId,
        providerId: provider.id,
        subject: result.nameId,
        correlationId: params.correlationId,
        reason: 'SAML Single Logout',
      });
    }

    return {
      loggedOut: result.loggedOut,
      revokedSessions,
      relayState: result.relayState,
    };
  }
}
