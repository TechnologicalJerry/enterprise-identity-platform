import {
  createAuthorizationServiceContainer,
  registerAuthorizationModule,
} from '@eip/authorization-service';
import { createDatabaseClient, TenantDatabaseContext, type DatabaseClient } from '@eip/database';
import {
  registerFederationModule,
  type OidcProtocolPort,
  type SamlProtocolPort,
} from '@eip/federation-service';
import {
  createIdentityServiceContainer,
  registerIdentityModule,
  setAuthCookies,
  type AuthCookieOptions,
  type IdentityServiceContainer,
} from '@eip/identity-service';
import { createLoggerOptions } from '@eip/logger';
import {
  createProvisioningServiceContainer,
  registerProvisioningAdminModule,
  registerScimProtocolModule,
} from '@eip/provisioning-service';
import {
  closeRedisClient,
  createRedisClient,
  generateUuid,
  InMemoryEphemeralStore,
  OpenBaoClientAdapter,
  RedisEphemeralStore,
  type EphemeralStorePort,
  type SecretsManagerPort,
} from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { registerTenantModule, type DnsResolverPort } from '@eip/tenant-service';
import { createAuthorizationGuards, registerFastifyCoreFoundation } from '@eip/validation';
import cookie from '@fastify/cookie';
import formbody from '@fastify/formbody';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Redis } from 'ioredis';
import type { ApiGatewayEnv } from './config/env.js';
import { registerSecurityPlugins } from './presentation/plugins/security.plugin.js';
import { registerSwaggerPlugins } from './presentation/plugins/swagger.plugin.js';
import { registerHealthRoutes } from './presentation/routes/health.routes.js';

export interface BuildGatewayAppOptions {
  readonly env: ApiGatewayEnv;
  readonly dbClient?: DatabaseClient | undefined;
  readonly redisClient?: Redis | undefined;
  readonly secretsManager?: SecretsManagerPort | undefined;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly dnsResolver?: DnsResolverPort | undefined;
  readonly oidcProtocol?: OidcProtocolPort | undefined;
  readonly samlProtocol?: SamlProtocolPort | undefined;
  readonly disableRedis?: boolean | undefined;
}

export async function buildGatewayApp(options: BuildGatewayAppOptions): Promise<{
  app: FastifyInstance;
  dbClient: DatabaseClient;
  redisClient?: Redis | undefined;
}> {
  const { env } = options;
  const ownsDb = !options.dbClient;
  const ownsRedis = !options.redisClient && !options.disableRedis;

  const dbClient =
    options.dbClient ??
    createDatabaseClient({
      connectionString: env.DATABASE_URL,
      maxPoolSize: env.DATABASE_POOL_MAX,
      ssl: env.DATABASE_SSL,
    });

  const redisClient = options.disableRedis
    ? undefined
    : (options.redisClient ??
      createRedisClient({
        url: env.REDIS_URL,
        keyPrefix: env.REDIS_KEY_PREFIX,
      }));

  const ephemeralStore: EphemeralStorePort =
    options.ephemeralStore ??
    (redisClient ? new RedisEphemeralStore(redisClient) : new InMemoryEphemeralStore());

  const secretsManager =
    options.secretsManager ??
    new OpenBaoClientAdapter({
      enabled: env.OPENBAO_ENABLED,
      address: env.OPENBAO_ADDR,
      token: env.OPENBAO_TOKEN,
      kvMount: env.OPENBAO_KV_MOUNT,
      timeoutMs: env.OPENBAO_REQUEST_TIMEOUT_MS,
    });

  const app = Fastify({
    logger: createLoggerOptions({
      serviceName: env.SERVICE_NAME,
      level: env.LOG_LEVEL,
      pretty: env.LOG_PRETTY,
    }),
    trustProxy: true,
    requestIdHeader: 'x-request-id',
  });

  registerFastifyCoreFoundation(app);
  await registerSecurityPlugins(app, env, redisClient);
  await app.register(cookie, { secret: env.COOKIE_SECRET });
  await app.register(formbody);
  await registerSwaggerPlugins(app);

  registerHealthRoutes(app, {
    serviceName: env.SERVICE_NAME,
    dbClient,
    redisClient,
    secretsManager,
  });

  const dbContext = new TenantDatabaseContext(dbClient);
  const cookieOptions: AuthCookieOptions = {
    secure: env.COOKIE_SECURE,
    apiPrefix: env.API_PREFIX,
    refreshTokenTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
  };

  const identityHolder: { container?: IdentityServiceContainer } = {};

  const authzContainer = createAuthorizationServiceContainer({
    dbContext,
    ephemeralStore,
    auditWriter: {
      async record(event) {
        if (!identityHolder.container) return;
        await identityHolder.container.auditRepository.record({
          id: generateUuid(),
          tenantId: event.tenantId ?? null,
          actorUserId: event.actorUserId ?? null,
          eventType: event.eventType,
          outcome: event.outcome,
          correlationId: event.correlationId,
          details: event.details,
        });
      },
    },
  });

  const identityContainer = createIdentityServiceContainer({
    dbContext,
    ephemeralStore,
    jwtSigningSecret: env.JWT_SIGNING_SECRET,
    jwtIssuer: env.JWT_ISSUER,
    jwtAudience: env.JWT_AUDIENCE,
    accessTokenTtlSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    jitAuthzBridge: {
      mapExternalAttributes: (params) =>
        authzContainer.reconcileGroupRolesUseCase.mapExternalAttributes(params),
      reconcileUserRolesFromGroups: (params) =>
        authzContainer.reconcileGroupRolesUseCase.reconcileUserRolesFromGroups({
          ...params,
          assignmentSource: 'JIT_GROUP_MAPPING',
        }),
    },
    onUserDeactivated: (tenantId, userId) =>
      authzContainer.evaluator.invalidateUserCache(tenantId, userId),
  });
  identityHolder.container = identityContainer;

  const guards = createAuthorizationGuards({
    platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
    resolver: {
      async authenticateToken(rawToken, correlationId) {
        const user = await identityContainer.validateSessionUseCase.execute(
          rawToken,
          correlationId,
        );
        return {
          userId: user.userId,
          tenantId: user.tenantId,
          sessionId: user.sessionId,
        };
      },
      resolveEffectiveAccess: (tenantId, userId) =>
        authzContainer.evaluator.getEffectiveAccess(tenantId, userId),
      async recordDeniedDecision(input) {
        await identityContainer.auditRepository.record({
          id: generateUuid(),
          tenantId: input.tenantId ?? null,
          actorUserId: input.userId ?? null,
          eventType: 'AUTHORIZATION_DENIED',
          outcome: 'FAILURE',
          correlationId: input.correlationId,
          details: {
            required: input.required,
            path: input.path,
            method: input.method,
            reason: input.reason,
          },
        });
      },
    },
  });

  const provisioningContainer = createProvisioningServiceContainer({
    dbContext,
    publicBaseUrl: env.PUBLIC_BASE_URL,
    authzBridge: {
      async reconcileUserRolesFromScimGroups(params) {
        await authzContainer.reconcileGroupRolesUseCase.reconcileUserRolesFromGroups({
          tenantId: params.tenantId,
          userId: params.userId,
          externalGroupIdentifiers: params.groupIdentifiers,
          internalGroupIds: params.internalGroupIds,
          assignmentSource: 'SCIM_GROUP_MAPPING',
          correlationId: params.correlationId,
        });
      },
      invalidateUserCache: (tenantId, userId) =>
        authzContainer.evaluator.invalidateUserCache(tenantId, userId),
    },
    sessionBridge: {
      async revokeAllUserSessions(params) {
        const ctx = TrustedTenantContext.createTrusted({
          tenantId: params.tenantId,
          source: 'auth_token',
          correlationId: params.correlationId,
          actorId: params.userId,
        });
        const revoked = await identityContainer.sessionRepository.revokeAllUserSessions(
          ctx,
          params.userId,
          params.reason,
        );
        await Promise.all(revoked.map((sid) => ephemeralStore.delete(`session:active:${sid}`)));
        return revoked.length;
      },
    },
    auditBridge: {
      async record(event) {
        await identityContainer.auditRepository.record({
          id: generateUuid(),
          tenantId: event.tenantId,
          actorUserId: event.actorUserId ?? null,
          eventType: event.eventType,
          outcome: event.outcome,
          correlationId: event.correlationId,
          details: event.details,
        });
      },
    },
  });

  await app.register(
    async (apiScope) => {
      await registerTenantModule(apiScope, {
        dbContext,
        guards,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        domainVerificationExpiryHours: env.DOMAIN_VERIFICATION_EXPIRY_HOURS,
        domainRevalidationIntervalDays: env.DOMAIN_REVALIDATION_INTERVAL_DAYS,
        dnsResolverTimeoutMs: env.DNS_RESOLVER_TIMEOUT_MS,
        dnsResolver: options.dnsResolver,
      });

      await registerIdentityModule(apiScope, {
        container: identityContainer,
        dbContext,
        ephemeralStore,
        guards,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        corsOrigins: env.CORS_ORIGINS,
        jwtSigningSecret: env.JWT_SIGNING_SECRET,
        jwtIssuer: env.JWT_ISSUER,
        jwtAudience: env.JWT_AUDIENCE,
        accessTokenTtlSeconds: env.ACCESS_TOKEN_TTL_SECONDS,
        refreshTokenTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
        cookieSecure: env.COOKIE_SECURE,
        apiPrefix: env.API_PREFIX,
        authRateLimitMax: env.AUTH_RATE_LIMIT_MAX,
        authRateLimitWindowMs: env.AUTH_RATE_LIMIT_WINDOW_MS,
      });

      await registerAuthorizationModule(apiScope, {
        container: authzContainer,
        dbContext,
        ephemeralStore,
        guards,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        auditWriter: {
          async record() {
            return;
          },
        },
      });

      await registerProvisioningAdminModule(apiScope, {
        container: provisioningContainer,
        dbContext,
        guards,
        publicBaseUrl: env.PUBLIC_BASE_URL,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        authzBridge: {
          async reconcileUserRolesFromScimGroups() {},
          async invalidateUserCache() {},
        },
        sessionBridge: {
          async revokeAllUserSessions() {
            return 0;
          },
        },
        auditBridge: {
          async record() {},
        },
      });

      await registerFederationModule(apiScope, {
        dbContext,
        secretsManager,
        ephemeralStore,
        guards,
        oidcProtocol: options.oidcProtocol,
        samlProtocol: options.samlProtocol,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        corsOrigins: env.CORS_ORIGINS,
        publicBaseUrl: env.PUBLIC_BASE_URL,
        apiPrefix: env.API_PREFIX,
        authTransactionTtlSeconds: env.AUTH_TRANSACTION_TTL_SECONDS,
        allowPrivateIdpUrls: env.ALLOW_PRIVATE_IDP_URLS,
        idpHttpTimeoutMs: env.IDP_HTTP_TIMEOUT_MS,
        authRateLimitMax: env.AUTH_RATE_LIMIT_MAX,
        authRateLimitWindowMs: env.AUTH_RATE_LIMIT_WINDOW_MS,
        loginBridge: {
          async completeFederatedLogin(payload) {
            return identityContainer.completeFederatedLoginUseCase.execute(payload);
          },
          async revokeSessionsByProviderSubject(params) {
            const ctx = TrustedTenantContext.createTrusted({
              tenantId: params.tenantId,
              source: 'auth_token',
              correlationId: params.correlationId,
            });
            const ext = await identityContainer.userRepository.findExternalIdentityBySubject(
              ctx,
              params.providerId,
              params.subject,
            );
            if (!ext) return 0;
            const revokedIds = await identityContainer.sessionRepository.revokeAllUserSessions(
              ctx,
              ext.userId,
              params.reason,
            );
            await Promise.all(
              revokedIds.map((sid) => ephemeralStore.delete(`session:active:${sid}`)),
            );
            return revokedIds.length;
          },
        },
        auditWriter: {
          async record(event) {
            await identityContainer.auditRepository.record({
              id: generateUuid(),
              tenantId: event.tenantId,
              actorUserId: event.actorUserId ?? null,
              eventType: event.eventType,
              outcome: event.outcome,
              correlationId: event.correlationId,
              ipAddress: event.ipAddress ?? null,
              userAgent: event.userAgent ?? null,
              details: event.details,
            });
          },
        },
        onFederatedAuthResult(reply, result) {
          setAuthCookies(
            reply,
            {
              ...result,
              user: {
                ...result.user,
                emailVerified: true,
                givenName: null,
                familyName: null,
                status: 'ACTIVE',
                hasPassword: false,
                passwordUpdatedAt: null,
                lastLoginAt: new Date().toISOString(),
                profile: {},
                createdAt: new Date().toISOString(),
                updatedAt: new Date().toISOString(),
              },
            },
            cookieOptions,
          );
        },
      });
    },
    { prefix: env.API_PREFIX },
  );

  await app.register(
    async (scimScope) => {
      await registerScimProtocolModule(scimScope, provisioningContainer, env.PUBLIC_BASE_URL);
    },
    { prefix: '/scim/v2' },
  );

  app.addHook('onClose', async () => {
    if (ownsRedis && redisClient) {
      await closeRedisClient(redisClient).catch((err: unknown) => {
        app.log.warn({ err }, 'Error while closing Redis client');
      });
    }
    if (ownsDb) {
      await dbClient.close().catch((err: unknown) => {
        app.log.warn({ err }, 'Error while closing PostgreSQL pool');
      });
    }
  });

  return { app, dbClient, redisClient };
}
