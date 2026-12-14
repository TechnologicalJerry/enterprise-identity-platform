import {
  generateSecureHexToken,
  type EphemeralStorePort,
  type SecretsManagerPort,
} from '@eip/security';
import { ForbiddenError, NotFoundError } from '@eip/shared-kernel';
import * as oidcClient from 'openid-client';
import type {
  OidcProviderConfig,
  SamlProviderConfig,
} from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import type { FederationAuditWriterPort } from '../interfaces/federated-login.port.js';
import type { OidcProtocolPort } from '../interfaces/oidc-protocol.port.js';
import type { SamlProtocolPort } from '../interfaces/saml-protocol.port.js';

export interface OidcAuthTransaction {
  readonly tenantId: string;
  readonly providerId: string;
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly redirectAfterLogin?: string | undefined;
}

export interface SamlRelayStateTransaction {
  readonly tenantId: string;
  readonly providerId: string;
  readonly redirectAfterLogin?: string | undefined;
}

export function oidcTxKey(state: string): string {
  return `sso:oidc:tx:${state}`;
}

export function samlRelayKey(relayState: string): string {
  return `sso:saml:relay:${relayState}`;
}

export class InitiateSsoUseCase {
  public constructor(
    private readonly providerRepo: IdentityProviderRepositoryPort,
    private readonly secretsManager: SecretsManagerPort,
    private readonly oidcProtocol: OidcProtocolPort,
    private readonly samlProtocol: SamlProtocolPort,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly auditWriter: FederationAuditWriterPort,
    private readonly publicBaseUrl: string,
    private readonly apiPrefix: string,
    private readonly txTtlSeconds: number,
  ) {}

  public async execute(params: {
    email?: string | undefined;
    providerId?: string | undefined;
    redirectAfterLogin?: string | undefined;
    correlationId: string;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
  }): Promise<{
    authorizationUrl: string;
    protocol: 'OIDC' | 'SAML';
    providerId: string;
    tenantId: string;
    state?: string | undefined;
  }> {
    let resolvedProviderId = params.providerId;
    let resolvedTenantId: string | undefined;

    if (params.email) {
      const normalized = params.email.trim().toLowerCase();
      const atIdx = normalized.lastIndexOf('@');
      if (atIdx > 0 && atIdx < normalized.length - 1) {
        const domain = normalized.slice(atIdx + 1);
        const resolved = await this.providerRepo.resolveEnabledProviderForDomain(domain);
        if (
          resolved &&
          resolved.tenantStatus === 'ACTIVE' &&
          resolved.provider &&
          resolved.provider.enabled &&
          resolved.allowedAuthMethods.includes(resolved.provider.protocol)
        ) {
          resolvedProviderId = resolved.provider.id;
          resolvedTenantId = resolved.tenantId;
        }
      }
    }

    if (!resolvedProviderId) {
      throw new NotFoundError('SSO IdentityProvider');
    }

    const provider = await this.providerRepo.findByIdPlatform(resolvedProviderId);
    if (!provider || !provider.enabled) {
      throw new ForbiddenError('Identity provider is not found or disabled');
    }

    if (resolvedTenantId && provider.tenantId !== resolvedTenantId) {
      throw new ForbiddenError('Provider does not belong to resolved tenant');
    }

    const secrets = provider.secretRef
      ? await this.secretsManager.readSecret(provider.secretRef)
      : null;

    if (provider.protocol === 'OIDC') {
      const oidcConfig = provider.config as OidcProviderConfig;
      const defaultCallback = `${this.publicBaseUrl.replace(/\/+$/, '')}${this.apiPrefix}/sso/oidc/${provider.id}/callback`;
      const redirectUri = oidcConfig.redirectUris[0] ?? defaultCallback;

      const state = oidcClient.randomState();
      const nonce = oidcClient.randomNonce();
      const codeVerifier = oidcClient.randomPKCECodeVerifier();
      const codeChallenge = await oidcClient.calculatePKCECodeChallenge(codeVerifier);

      const tx: OidcAuthTransaction = {
        tenantId: provider.tenantId,
        providerId: provider.id,
        state,
        nonce,
        codeVerifier,
        redirectUri,
        redirectAfterLogin: params.redirectAfterLogin,
      };
      await this.ephemeralStore.set(oidcTxKey(state), JSON.stringify(tx), this.txTtlSeconds);

      const authorizationUrl = await this.oidcProtocol.buildAuthorizationUrl({
        config: oidcConfig,
        clientSecret: secrets?.['clientSecret'],
        redirectUri,
        state,
        nonce,
        codeChallenge,
        loginHint: params.email,
      });

      await this.auditWriter.record({
        tenantId: provider.tenantId,
        eventType: 'AUTH_SSO_INITIATED',
        outcome: 'SUCCESS',
        correlationId: params.correlationId,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        details: { providerId: provider.id, protocol: 'OIDC' },
      });

      return {
        authorizationUrl,
        protocol: 'OIDC',
        providerId: provider.id,
        tenantId: provider.tenantId,
        state,
      };
    }

    const samlConfig = provider.config as SamlProviderConfig;
    const relayState = generateSecureHexToken(24);
    const relayTx: SamlRelayStateTransaction = {
      tenantId: provider.tenantId,
      providerId: provider.id,
      redirectAfterLogin: params.redirectAfterLogin,
    };
    await this.ephemeralStore.set(
      samlRelayKey(relayState),
      JSON.stringify(relayTx),
      this.txTtlSeconds,
    );

    const authorizationUrl = await this.samlProtocol.createAuthnRequestUrl({
      config: samlConfig,
      spPrivateKeyPem: secrets?.['samlPrivateKeyPem'],
      spSigningCertPem: secrets?.['samlSigningCertPem'],
      relayState,
    });

    await this.auditWriter.record({
      tenantId: provider.tenantId,
      eventType: 'AUTH_SSO_INITIATED',
      outcome: 'SUCCESS',
      correlationId: params.correlationId,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      details: { providerId: provider.id, protocol: 'SAML' },
    });

    return {
      authorizationUrl,
      protocol: 'SAML',
      providerId: provider.id,
      tenantId: provider.tenantId,
      state: relayState,
    };
  }
}
