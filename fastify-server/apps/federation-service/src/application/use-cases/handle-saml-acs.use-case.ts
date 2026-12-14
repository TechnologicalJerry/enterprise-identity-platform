import type { EphemeralStorePort, SecretsManagerPort } from '@eip/security';
import { ForbiddenError, UnauthorizedError } from '@eip/shared-kernel';
import type {
  ProviderType,
  SamlProviderConfig,
} from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import type {
  FederatedAuthResult,
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
} from '../interfaces/federated-login.port.js';
import type { IdentityProviderAdapter } from '../interfaces/provider-adapter.port.js';
import type { SamlProtocolPort } from '../interfaces/saml-protocol.port.js';
import { samlRelayKey, type SamlRelayStateTransaction } from './initiate-sso.use-case.js';

export class HandleSamlAcsUseCase {
  public constructor(
    private readonly providerRepo: IdentityProviderRepositoryPort,
    private readonly secretsManager: SecretsManagerPort,
    private readonly samlProtocol: SamlProtocolPort,
    private readonly adapters: ReadonlyMap<ProviderType, IdentityProviderAdapter>,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly loginBridge: FederatedLoginBridgePort,
    private readonly auditWriter: FederationAuditWriterPort,
  ) {}

  public async execute(params: {
    providerId: string;
    samlResponse: string;
    relayState?: string | undefined;
    correlationId: string;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
  }): Promise<{ authResult: FederatedAuthResult; redirectAfterLogin?: string | undefined }> {
    const provider = await this.providerRepo.findByIdPlatform(params.providerId);
    if (!provider || !provider.enabled || provider.protocol !== 'SAML') {
      throw new ForbiddenError('SAML identity provider is disabled or unavailable');
    }

    const samlConfig = provider.config as SamlProviderConfig;
    let redirectAfterLogin: string | undefined;

    if (params.relayState) {
      const rawRelay = await this.ephemeralStore.consume(samlRelayKey(params.relayState));
      if (!rawRelay) {
        if (!samlConfig.allowIdpInitiated) {
          throw new UnauthorizedError('Invalid or expired SAML RelayState');
        }
      } else {
        const relayTx = JSON.parse(rawRelay) as SamlRelayStateTransaction;
        if (relayTx.providerId !== provider.id || relayTx.tenantId !== provider.tenantId) {
          throw new UnauthorizedError('SAML RelayState tenant/provider mismatch');
        }
        redirectAfterLogin = relayTx.redirectAfterLogin;
      }
    } else if (!samlConfig.allowIdpInitiated) {
      throw new UnauthorizedError('IdP-initiated SAML SSO is disabled for this provider');
    }

    const secrets = provider.secretRef
      ? await this.secretsManager.readSecret(provider.secretRef)
      : null;

    let validated;
    try {
      validated = await this.samlProtocol.validatePostResponse({
        config: samlConfig,
        spPrivateKeyPem: secrets?.['samlPrivateKeyPem'],
        samlResponse: params.samlResponse,
        allowIdpInitiated: samlConfig.allowIdpInitiated,
      });
    } catch (err) {
      await this.auditWriter.record({
        tenantId: provider.tenantId,
        eventType: 'AUTH_SSO_FAILURE',
        outcome: 'FAILURE',
        correlationId: params.correlationId,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        details: {
          providerId: provider.id,
          protocol: 'SAML',
          reason: err instanceof Error ? err.message : 'saml_validation_failed',
        },
      });
      throw err;
    }

    const adapter = this.adapters.get(provider.providerType);
    if (!adapter) {
      throw new ForbiddenError(`Missing adapter for provider '${provider.providerType}'`);
    }

    const normalized = adapter.extractNormalizedClaims(
      {
        ...validated.attributes,
        nameID: validated.nameId,
        sub: validated.nameId,
      },
      samlConfig.claimMapping,
    );

    const authResult = await this.loginBridge.completeFederatedLogin({
      tenantId: provider.tenantId,
      providerId: provider.id,
      protocol: 'SAML',
      providerSubject: normalized.subject,
      email: normalized.email,
      emailVerified: normalized.emailVerified,
      displayName: normalized.displayName,
      givenName: normalized.givenName,
      familyName: normalized.familyName,
      mfaVerified: normalized.mfaVerified,
      attributes: {
        ...normalized.rawAttributes,
        groups: normalized.groups,
        ...(validated.sessionIndex ? { samlSessionIndex: validated.sessionIndex } : {}),
      },
      correlationId: params.correlationId,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    return { authResult, redirectAfterLogin };
  }
}
