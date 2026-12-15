import { parseCorsOrigins } from '@eip/config';
import { createDatabaseClient, TenantDatabaseContext, type DatabaseClient } from '@eip/database';
import { createLoggerOptions } from '@eip/logger';
import {
  closeRedisClient,
  createRedisClient,
  OpenBaoClientAdapter,
  RedisEphemeralStore,
  type EphemeralStorePort,
  type SecretsManagerPort,
} from '@eip/security';
import { registerFastifyCoreFoundation } from '@eip/validation';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import formbody from '@fastify/formbody';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Redis } from 'ioredis';
import type {
  FederatedLoginBridgePort,
  FederationAuditWriterPort,
} from './application/interfaces/federated-login.port.js';
import type { FederationServiceEnv } from './config/env.js';
import { registerFederationModule } from './module.js';

export interface BuildFederationServiceAppOptions {
  readonly env: FederationServiceEnv;
  readonly loginBridge: FederatedLoginBridgePort;
  readonly auditWriter: FederationAuditWriterPort;
  readonly dbClient?: DatabaseClient | undefined;
  readonly redisClient?: Redis | undefined;
  readonly secretsManager?: SecretsManagerPort | undefined;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly disableRedis?: boolean | undefined;
}

export async function buildFederationServiceApp(
  options: BuildFederationServiceAppOptions,
): Promise<{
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

  const ephemeralStore =
    options.ephemeralStore ?? (redisClient ? new RedisEphemeralStore(redisClient) : undefined);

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
      serviceName: 'federation-service',
      level: env.LOG_LEVEL,
      pretty: env.LOG_PRETTY,
    }),
    trustProxy: true,
  });

  registerFastifyCoreFoundation(app);
  await app.register(helmet);
  await app.register(cors, { origin: parseCorsOrigins(env.CORS_ORIGINS), credentials: true });
  await app.register(cookie, { secret: env.COOKIE_SECRET });
  await app.register(formbody);
  await app.register(rateLimit, {
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW_MS,
  });

  app.get('/health', async () => ({ status: 'ok', service: 'federation-service' }));

  const dbContext = new TenantDatabaseContext(dbClient);
  await app.register(
    async (scoped) => {
      await registerFederationModule(scoped, {
        dbContext,
        secretsManager,
        loginBridge: options.loginBridge,
        auditWriter: options.auditWriter,
        ephemeralStore,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        corsOrigins: env.CORS_ORIGINS,
        publicBaseUrl: env.PUBLIC_BASE_URL,
        apiPrefix: env.API_PREFIX,
        authTransactionTtlSeconds: env.AUTH_TRANSACTION_TTL_SECONDS,
        allowPrivateIdpUrls: env.ALLOW_PRIVATE_IDP_URLS,
        idpHttpTimeoutMs: env.IDP_HTTP_TIMEOUT_MS,
        authRateLimitMax: env.AUTH_RATE_LIMIT_MAX,
        authRateLimitWindowMs: env.AUTH_RATE_LIMIT_WINDOW_MS,
      });
    },
    { prefix: env.API_PREFIX },
  );

  app.addHook('onClose', async () => {
    if (ownsRedis && redisClient) {
      await closeRedisClient(redisClient).catch((err: unknown) => {
        app.log.warn({ err }, 'Error closing Redis client');
      });
    }
    if (ownsDb) {
      await dbClient.close().catch((err: unknown) => {
        app.log.warn({ err }, 'Error closing database pool');
      });
    }
  });

  return { app, dbClient, redisClient };
}
