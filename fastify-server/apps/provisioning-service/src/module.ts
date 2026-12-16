import type { TenantDatabaseContext } from '@eip/database';
import { createAuthorizationGuards, type AuthorizationGuards } from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type {
  ProvisioningAuditBridgePort,
  ProvisioningAuthzBridgePort,
  ProvisioningSessionBridgePort,
} from './application/interfaces/provisioning-bridge.port.js';
import {
  createProvisioningServiceContainer,
  type ProvisioningServiceContainer,
} from './infrastructure/di/container.js';
import { ProvisioningController } from './presentation/controllers/provisioning.controller.js';
import {
  registerProvisioningAdminRoutes,
  registerScimProtocolRoutes,
} from './presentation/routes/provisioning.routes.js';

export type {
  ProvisioningAuditBridgePort,
  ProvisioningAuthzBridgePort,
  ProvisioningServiceContainer,
  ProvisioningSessionBridgePort,
};
export { createProvisioningServiceContainer };

export interface ProvisioningModuleOptions {
  readonly container?: ProvisioningServiceContainer | undefined;
  readonly dbContext: TenantDatabaseContext;
  readonly authzBridge: ProvisioningAuthzBridgePort;
  readonly sessionBridge: ProvisioningSessionBridgePort;
  readonly auditBridge: ProvisioningAuditBridgePort;
  readonly publicBaseUrl: string;
  readonly guards?: AuthorizationGuards | undefined;
  readonly platformAdminApiKey: string;
}

export async function registerProvisioningAdminModule(
  fastify: FastifyInstance,
  options: ProvisioningModuleOptions,
): Promise<ProvisioningServiceContainer> {
  const container =
    options.container ??
    createProvisioningServiceContainer({
      dbContext: options.dbContext,
      authzBridge: options.authzBridge,
      sessionBridge: options.sessionBridge,
      auditBridge: options.auditBridge,
      publicBaseUrl: options.publicBaseUrl,
    });

  const guards =
    options.guards ??
    createAuthorizationGuards({
      platformAdminApiKey: options.platformAdminApiKey,
    });

  const controller = new ProvisioningController(container, options.publicBaseUrl);
  registerProvisioningAdminRoutes(fastify, controller, guards);
  return container;
}

export async function registerScimProtocolModule(
  fastify: FastifyInstance,
  container: ProvisioningServiceContainer,
  publicBaseUrl: string,
): Promise<void> {
  const controller = new ProvisioningController(container, publicBaseUrl);
  registerScimProtocolRoutes(fastify, controller, container.manageTokensUseCase);
}
