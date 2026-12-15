import { parseCorsOrigins } from '@eip/config';
import type { TenantDatabaseContext } from '@eip/database';
import type { EphemeralStorePort, SecretsManagerPort } from '@eip/security';
import { createAuthorizationGuards, type AuthorizationGuards } from '@eip/validation';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type {
  FederatedAuthResult,
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
} from './application/interfaces/federated-login.port.js';
import type { OidcProtocolPort } from './application/interfaces/oidc-protocol.port.js';
import type { SamlProtocolPort } from './application/interfaces/saml-protocol.port.js';
import {
  createFederationServiceContainer,
  type FederationServiceContainer,
} from './infrastructure/di/container.js';
import { FederationController } from './presentation/controllers/federation.controller.js';
import { registerFederationRoutes } from './presentation/routes/federation.routes.js';

export type {
  FederatedAuthResult,
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
  FederationServiceContainer,
  OidcProtocolPort,
  SamlProtocolPort,
};

export interface FederationModuleOptions {
  readonly dbContext: TenantDatabaseContext;
  readonly secretsManager: SecretsManagerPort;
  readonly loginBridge: FederatedLoginBridgePort;
  readonly auditWriter: FederationAuditWriterPort;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly oidcProtocol?: OidcProtocolPort | undefined;
  readonly samlProtocol?: SamlProtocolPort | undefined;
  readonly guards?: AuthorizationGuards | undefined;
  readonly platformAdminApiKey: string;
  readonly corsOrigins: string;
  readonly publicBaseUrl: string;
  readonly apiPrefix: string;
  readonly authTransactionTtlSeconds: number;
  readonly allowPrivateIdpUrls: boolean;
  readonly idpHttpTimeoutMs: number;
  readonly authRateLimitMax: number;
  readonly authRateLimitWindowMs: number;
  readonly onFederatedAuthResult?: (reply: FastifyReply, result: FederatedAuthResult) => void;
}

export async function registerFederationModule(
  fastify: FastifyInstance,
  options: FederationModuleOptions,
): Promise<FederationServiceContainer> {
  const container = createFederationServiceContainer({
    dbContext: options.dbContext,
    secretsManager: options.secretsManager,
    loginBridge: options.loginBridge,
    auditWriter: options.auditWriter,
    ephemeralStore: options.ephemeralStore,
    oidcProtocol: options.oidcProtocol,
    samlProtocol: options.samlProtocol,
    publicBaseUrl: options.publicBaseUrl,
    apiPrefix: options.apiPrefix,
    authTransactionTtlSeconds: options.authTransactionTtlSeconds,
    allowPrivateIdpUrls: options.allowPrivateIdpUrls,
    idpHttpTimeoutMs: options.idpHttpTimeoutMs,
  });

  const controller = new FederationController(
    container,
    options.publicBaseUrl,
    parseCorsOrigins(options.corsOrigins),
    options.onFederatedAuthResult,
  );
  const guards =
    options.guards ??
    createAuthorizationGuards({
      platformAdminApiKey: options.platformAdminApiKey,
    });

  registerFederationRoutes(fastify, controller, {
    guards,
    authRateLimitMax: options.authRateLimitMax,
    authRateLimitWindowMs: options.authRateLimitWindowMs,
  });

  return container;
}
