import { parseCorsOrigins } from '@eip/config';
import { createDatabaseClient, TenantDatabaseContext, type DatabaseClient } from '@eip/database';
import { createLoggerOptions } from '@eip/logger';
import {
  closeRedisClient,
  createRedisClient,
  RedisEphemeralStore,
  type EphemeralStorePort,
} from '@eip/security';
import { registerFastifyCoreFoundation } from '@eip/validation';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Redis } from 'ioredis';
import type { IdentityServiceEnv } from './config/env.js';
import { registerIdentityModule } from './module.js';

export interface BuildIdentityServiceAppOptions {
  readonly env: IdentityServiceEnv;
  readonly dbClient?: DatabaseClient | undefined;
  readonly redisClient?: Redis | undefined;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly disableRedis?: boolean | undefined;
}

export async function buildIdentityServiceApp(options: BuildIdentityServiceAppOptions): Promise<{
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

  const app = Fastify({
    logger: createLoggerOptions({
      serviceName: 'identity-service',
      level: env.LOG_LEVEL,
      pretty: env.LOG_PRETTY,
    }),
    trustProxy: true,
  });

  registerFastifyCoreFoundation(app);
  await app.register(helmet);
  await app.register(cors, {
    origin: parseCorsOrigins(env.CORS_ORIGINS),
    credentials: true,
  });
  await app.register(cookie, { secret: env.COOKIE_SECRET });
  await app.register(rateLimit, {
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW_MS,
  });

  app.get('/health', async () => ({ status: 'ok', service: 'identity-service' }));

  const dbContext = new TenantDatabaseContext(dbClient);
  await app.register(
    async (scoped) => {
      await registerIdentityModule(scoped, {
        dbContext,
        ephemeralStore,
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
