import { parseCorsOrigins } from '@eip/config';
import type { TenantDatabaseContext } from '@eip/database';
import type { EphemeralStorePort, PasswordHasherPort } from '@eip/security';
import { createAuthorizationGuards, type AuthorizationGuards } from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { AuthTokenResultDto } from './application/dto/identity.dto.js';
import type { TenantPolicyReaderPort } from './application/interfaces/tenant-policy-reader.port.js';
import type {
  FederatedLoginInput,
  JitAuthorizationBridgePort,
} from './application/use-cases/complete-federated-login.use-case.js';
import type { AuthAuditRepositoryPort } from './domain/repositories/audit-event.repository.js';
import {
  createIdentityServiceContainer,
  type IdentityServiceContainer,
} from './infrastructure/di/container.js';
import {
  clearAuthCookies,
  setAuthCookies,
  type AuthCookieOptions,
} from './presentation/cookies.js';
import { IdentityController } from './presentation/controllers/identity.controller.js';
import { createRequireAuthPreHandler } from './presentation/middleware/auth.middleware.js';
import { registerIdentityRoutes } from './presentation/routes/identity.routes.js';

export type {
  AuthCookieOptions,
  AuthAuditRepositoryPort,
  AuthTokenResultDto,
  FederatedLoginInput,
  IdentityServiceContainer,
  JitAuthorizationBridgePort,
};
export { clearAuthCookies, createIdentityServiceContainer, setAuthCookies };

export interface IdentityModuleOptions {
  readonly container?: IdentityServiceContainer | undefined;
  readonly dbContext: TenantDatabaseContext;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly passwordHasher?: PasswordHasherPort | undefined;
  readonly tenantPolicyReader?: TenantPolicyReaderPort | undefined;
  readonly jitAuthzBridge?: JitAuthorizationBridgePort | undefined;
  readonly onUserDeactivated?: ((tenantId: string, userId: string) => Promise<void>) | undefined;
  readonly guards?: AuthorizationGuards | undefined;
  readonly platformAdminApiKey: string;
  readonly corsOrigins: string;
  readonly jwtSigningSecret: string;
  readonly jwtIssuer: string;
  readonly jwtAudience: string;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlDays: number;
  readonly cookieSecure: boolean;
  readonly apiPrefix: string;
  readonly authRateLimitMax: number;
  readonly authRateLimitWindowMs: number;
}

export async function registerIdentityModule(
  fastify: FastifyInstance,
  options: IdentityModuleOptions,
): Promise<IdentityServiceContainer> {
  const container =
    options.container ??
    createIdentityServiceContainer({
      dbContext: options.dbContext,
      ephemeralStore: options.ephemeralStore,
      passwordHasher: options.passwordHasher,
      tenantPolicyReader: options.tenantPolicyReader,
      jitAuthzBridge: options.jitAuthzBridge,
      onUserDeactivated: options.onUserDeactivated,
      jwtSigningSecret: options.jwtSigningSecret,
      jwtIssuer: options.jwtIssuer,
      jwtAudience: options.jwtAudience,
      accessTokenTtlSeconds: options.accessTokenTtlSeconds,
      refreshTokenTtlDays: options.refreshTokenTtlDays,
    });

  const cookieOptions: AuthCookieOptions = {
    secure: options.cookieSecure,
    apiPrefix: options.apiPrefix,
    refreshTokenTtlDays: options.refreshTokenTtlDays,
  };

  const controller = new IdentityController(container, cookieOptions);
  const guards =
    options.guards ??
    createAuthorizationGuards({
      platformAdminApiKey: options.platformAdminApiKey,
    });
  const requireAuthPreHandler = createRequireAuthPreHandler(
    container.validateSessionUseCase,
    parseCorsOrigins(options.corsOrigins),
  );

  registerIdentityRoutes(fastify, controller, {
    guards,
    requireAuthPreHandler,
    authRateLimitMax: options.authRateLimitMax,
    authRateLimitWindowMs: options.authRateLimitWindowMs,
  });

  return container;
}
