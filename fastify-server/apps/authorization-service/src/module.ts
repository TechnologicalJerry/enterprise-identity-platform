import type { TenantDatabaseContext } from '@eip/database';
import type { EphemeralStorePort } from '@eip/security';
import { createAuthorizationGuards, type AuthorizationGuards } from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { AuthzAuditWriterPort } from './application/interfaces/authz-audit.port.js';
import {
  createAuthorizationServiceContainer,
  type AuthorizationServiceContainer,
} from './infrastructure/di/container.js';
import { AuthorizationController } from './presentation/controllers/authorization.controller.js';
import { registerAuthorizationRoutes } from './presentation/routes/authorization.routes.js';

export type { AuthzAuditWriterPort, AuthorizationServiceContainer };
export { createAuthorizationServiceContainer };

export interface AuthorizationModuleOptions {
  readonly container?: AuthorizationServiceContainer | undefined;
  readonly dbContext: TenantDatabaseContext;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly auditWriter: AuthzAuditWriterPort;
  readonly guards?: AuthorizationGuards | undefined;
  readonly platformAdminApiKey: string;
}

export async function registerAuthorizationModule(
  fastify: FastifyInstance,
  options: AuthorizationModuleOptions,
): Promise<AuthorizationServiceContainer> {
  const container =
    options.container ??
    createAuthorizationServiceContainer({
      dbContext: options.dbContext,
      ephemeralStore: options.ephemeralStore,
      auditWriter: options.auditWriter,
    });

  const guards =
    options.guards ??
    createAuthorizationGuards({
      platformAdminApiKey: options.platformAdminApiKey,
    });

  const controller = new AuthorizationController(container);
  registerAuthorizationRoutes(fastify, controller, guards);
  return container;
}
