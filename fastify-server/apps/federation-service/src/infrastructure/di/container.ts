import type { TenantDatabaseContext } from '@eip/database';
import {
  InMemoryEphemeralStore,
  type EphemeralStorePort,
  type SecretsManagerPort,
} from '@eip/security';
import type {
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
} from '../../application/interfaces/federated-login.port.js';
import type { OidcProtocolPort } from '../../application/interfaces/oidc-protocol.port.js';
import type { IdentityProviderAdapter } from '../../application/interfaces/provider-adapter.port.js';
import type { SamlProtocolPort } from '../../application/interfaces/saml-protocol.port.js';
import { EmailFirstDiscoverUseCase } from '../../application/use-cases/email-first-discover.use-case.js';
import { HandleFederatedMetadataAndLogoutUseCase } from '../../application/use-cases/handle-logout.use-case.js';
import { HandleOidcCallbackUseCase } from '../../application/use-cases/handle-oidc-callback.use-case.js';
import { HandleSamlAcsUseCase } from '../../application/use-cases/handle-saml-acs.use-case.js';
import { InitiateSsoUseCase } from '../../application/use-cases/initiate-sso.use-case.js';
import { ManageIdentityProviderUseCase } from '../../application/use-cases/manage-identity-provider.use-case.js';
import type { ProviderType } from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import { NodeSamlProtocolAdapter } from '../adapters/protocols/node-saml.adapter.js';
import { OpenIdClientProtocolAdapter } from '../adapters/protocols/openid-client.adapter.js';
import { AdfsAdapter } from '../adapters/providers/adfs.adapter.js';
import { EntraIdAdapter } from '../adapters/providers/entra-id.adapter.js';
import {
  GenericOidcAdapter,
  GenericSamlAdapter,
} from '../adapters/providers/generic-providers.adapter.js';
import { OktaAdapter } from '../adapters/providers/okta.adapter.js';
import { DrizzleIdentityProviderRepository } from '../repositories/drizzle-identity-provider.repository.js';

export interface FederationServiceContainerDeps {
  readonly dbContext: TenantDatabaseContext;
  readonly secretsManager: SecretsManagerPort;
  readonly loginBridge: FederatedLoginBridgePort;
  readonly auditWriter: FederationAuditWriterPort;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly oidcProtocol?: OidcProtocolPort | undefined;
  readonly samlProtocol?: SamlProtocolPort | undefined;
  readonly publicBaseUrl: string;
  readonly apiPrefix: string;
  readonly authTransactionTtlSeconds: number;
  readonly allowPrivateIdpUrls: boolean;
  readonly idpHttpTimeoutMs: number;
}

export interface FederationServiceContainer {
  readonly providerRepo: IdentityProviderRepositoryPort;
  readonly manageProviderUseCase: ManageIdentityProviderUseCase;
  readonly emailFirstDiscoverUseCase: EmailFirstDiscoverUseCase;
  readonly initiateSsoUseCase: InitiateSsoUseCase;
  readonly handleOidcCallbackUseCase: HandleOidcCallbackUseCase;
  readonly handleSamlAcsUseCase: HandleSamlAcsUseCase;
  readonly metadataAndLogoutUseCase: HandleFederatedMetadataAndLogoutUseCase;
}

export function createFederationServiceContainer(
  deps: FederationServiceContainerDeps,
): FederationServiceContainer {
  const providerRepo = new DrizzleIdentityProviderRepository(deps.dbContext);
  const ephemeralStore = deps.ephemeralStore ?? new InMemoryEphemeralStore();
  const oidcProtocol =
    deps.oidcProtocol ??
    new OpenIdClientProtocolAdapter(deps.allowPrivateIdpUrls, deps.idpHttpTimeoutMs);
  const samlProtocol =
    deps.samlProtocol ??
    new NodeSamlProtocolAdapter(ephemeralStore, deps.allowPrivateIdpUrls, deps.idpHttpTimeoutMs);

  const adapters = new Map<ProviderType, IdentityProviderAdapter>([
    ['ENTRA_ID', new EntraIdAdapter()],
    ['OKTA', new OktaAdapter()],
    ['ADFS', new AdfsAdapter()],
    ['GENERIC_OIDC', new GenericOidcAdapter()],
    ['GENERIC_SAML', new GenericSamlAdapter()],
  ]);

  return {
    providerRepo,
    manageProviderUseCase: new ManageIdentityProviderUseCase(
      providerRepo,
      deps.secretsManager,
      adapters,
      oidcProtocol,
      samlProtocol,
      deps.auditWriter,
      deps.allowPrivateIdpUrls,
    ),
    emailFirstDiscoverUseCase: new EmailFirstDiscoverUseCase(providerRepo),
    initiateSsoUseCase: new InitiateSsoUseCase(
      providerRepo,
      deps.secretsManager,
      oidcProtocol,
      samlProtocol,
      ephemeralStore,
      deps.auditWriter,
      deps.publicBaseUrl,
      deps.apiPrefix,
      deps.authTransactionTtlSeconds,
    ),
    handleOidcCallbackUseCase: new HandleOidcCallbackUseCase(
      providerRepo,
      deps.secretsManager,
      oidcProtocol,
      adapters,
      ephemeralStore,
      deps.loginBridge,
      deps.auditWriter,
    ),
    handleSamlAcsUseCase: new HandleSamlAcsUseCase(
      providerRepo,
      deps.secretsManager,
      samlProtocol,
      adapters,
      ephemeralStore,
      deps.loginBridge,
      deps.auditWriter,
    ),
    metadataAndLogoutUseCase: new HandleFederatedMetadataAndLogoutUseCase(
      providerRepo,
      deps.secretsManager,
      oidcProtocol,
      samlProtocol,
      deps.loginBridge,
    ),
  };
}
