import type { EphemeralStorePort, SecretsManagerPort } from '@eip/security';
import { ForbiddenError, UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type {
  OidcProviderConfig,
  ProviderType,
} from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import type {
  FederatedAuthResult,
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
} from '../interfaces/federated-login.port.js';
import type { OidcProtocolPort } from '../interfaces/oidc-protocol.port.js';
import type { IdentityProviderAdapter } from '../interfaces/provider-adapter.port.js';
import { oidcTxKey, type OidcAuthTransaction } from './initiate-sso.use-case.js';

export class HandleOidcCallbackUseCase {
  public constructor(
    private readonly providerRepo: IdentityProviderRepositoryPort,
    private readonly secretsManager: SecretsManagerPort,
    private readonly oidcProtocol: OidcProtocolPort,
    private readonly adapters: ReadonlyMap<ProviderType, IdentityProviderAdapter>,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly loginBridge: FederatedLoginBridgePort,
    private readonly auditWriter: FederationAuditWriterPort,
  ) {}

  public async execute(params: {
    providerId: string;
    state: string;
    fullCallbackUrl: string;
    correlationId: string;
    ipAddress?: string | null | undefined;
    userAgent?: string | null | undefined;
  }): Promise<{ authResult: FederatedAuthResult; redirectAfterLogin?: string | undefined }> {
    const rawTx = await this.ephemeralStore.consume(oidcTxKey(params.state));
    if (!rawTx) {
      throw new UnauthorizedError('Invalid, expired, or already-used OIDC authentication state');
    }

    const tx = JSON.parse(rawTx) as OidcAuthTransaction;
    if (tx.providerId !== params.providerId || tx.state !== params.state) {
      throw new UnauthorizedError('OIDC callback state/provider mismatch');
    }

    const context = TrustedTenantContext.createTrusted({
      tenantId: tx.tenantId,
      source: 'auth_token',
      correlationId: params.correlationId,
    });

    const provider = await this.providerRepo.findById(context, tx.providerId);
    if (!provider || !provider.enabled || provider.protocol !== 'OIDC') {
      throw new ForbiddenError('OIDC identity provider is disabled or unavailable');
    }

    const oidcConfig = provider.config as OidcProviderConfig;
    const secrets = provider.secretRef
      ? await this.secretsManager.readSecret(provider.secretRef)
      : null;

    let tokenResult;
    try {
      tokenResult = await this.oidcProtocol.exchangeCodeAndValidate({
        config: oidcConfig,
        clientSecret: secrets?.['clientSecret'],
        callbackUrl: params.fullCallbackUrl,
        expectedState: tx.state,
        expectedNonce: tx.nonce,
        codeVerifier: tx.codeVerifier,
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
          protocol: 'OIDC',
          reason: err instanceof Error ? err.message : 'oidc_token_exchange_failed',
        },
      });
      throw err;
    }

    const adapter = this.adapters.get(provider.providerType);
    if (!adapter) {
      throw new ForbiddenError(`Missing adapter for provider '${provider.providerType}'`);
    }

    const mergedClaims: Record<string, unknown> = {
      ...tokenResult.userinfoClaims,
      ...tokenResult.idTokenClaims,
      sub: tokenResult.subject,
    };
    const normalized = adapter.extractNormalizedClaims(mergedClaims, oidcConfig.claimMapping);

    const authResult = await this.loginBridge.completeFederatedLogin({
      tenantId: provider.tenantId,
      providerId: provider.id,
      protocol: 'OIDC',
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
      },
      correlationId: params.correlationId,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    return {
      authResult,
      redirectAfterLogin: tx.redirectAfterLogin,
    };
  }
}
