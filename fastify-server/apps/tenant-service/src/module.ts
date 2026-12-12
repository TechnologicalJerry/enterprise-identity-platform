import type { TenantDatabaseContext } from '@eip/database';
import { createAuthorizationGuards, type AuthorizationGuards } from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { DnsResolverPort } from './application/interfaces/dns-resolver.port.js';
import type { TokenGeneratorPort } from './application/interfaces/token-generator.port.js';
import { createTenantServiceContainer } from './infrastructure/di/container.js';
import { DomainController } from './presentation/controllers/domain.controller.js';
import { TenantController } from './presentation/controllers/tenant.controller.js';
import { registerDomainRoutes } from './presentation/routes/domain.routes.js';
import { registerTenantRoutes } from './presentation/routes/tenant.routes.js';

export type { DnsResolverPort, TokenGeneratorPort };

export interface TenantModuleOptions {
  readonly dbContext: TenantDatabaseContext;
  readonly platformAdminApiKey: string;
  readonly guards?: AuthorizationGuards | undefined;
  readonly domainVerificationExpiryHours: number;
  readonly domainRevalidationIntervalDays: number;
  readonly dnsResolverTimeoutMs: number;
  readonly dnsResolver?: DnsResolverPort | undefined;
  readonly tokenGenerator?: TokenGeneratorPort | undefined;
}

export async function registerTenantModule(
  fastify: FastifyInstance,
  options: TenantModuleOptions,
): Promise<void> {
  const container = createTenantServiceContainer({
    dbContext: options.dbContext,
    dnsResolver: options.dnsResolver,
    tokenGenerator: options.tokenGenerator,
    domainVerificationExpiryHours: options.domainVerificationExpiryHours,
    domainRevalidationIntervalDays: options.domainRevalidationIntervalDays,
    dnsResolverTimeoutMs: options.dnsResolverTimeoutMs,
  });

  const guards =
    options.guards ??
    createAuthorizationGuards({
      platformAdminApiKey: options.platformAdminApiKey,
    });

  const tenantController = new TenantController(container);
  const domainController = new DomainController(container);

  registerTenantRoutes(fastify, tenantController, guards);
  registerDomainRoutes(fastify, domainController, guards);
}
