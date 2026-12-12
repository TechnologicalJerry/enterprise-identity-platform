import { parseCorsOrigins } from '@eip/config';
import { createDatabaseClient, TenantDatabaseContext, type DatabaseClient } from '@eip/database';
import { createLoggerOptions } from '@eip/logger';
import { registerFastifyCoreFoundation } from '@eip/validation';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import type { DnsResolverPort } from './application/interfaces/dns-resolver.port.js';
import type { TenantServiceEnv } from './config/env.js';
import { registerTenantModule } from './module.js';

export interface BuildTenantServiceAppOptions {
  readonly env: TenantServiceEnv;
  readonly dbClient?: DatabaseClient | undefined;
  readonly dnsResolver?: DnsResolverPort | undefined;
}

export async function buildTenantServiceApp(options: BuildTenantServiceAppOptions): Promise<{
  app: FastifyInstance;
  dbClient: DatabaseClient;
}> {
  const { env } = options;
  const ownsDb = !options.dbClient;
  const dbClient =
    options.dbClient ??
    createDatabaseClient({
      connectionString: env.DATABASE_URL,
      maxPoolSize: env.DATABASE_POOL_MAX,
      ssl: env.DATABASE_SSL,
    });

  const app = Fastify({
    logger: createLoggerOptions({
      serviceName: 'tenant-service',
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
  await app.register(rateLimit, {
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW_MS,
  });

  app.get('/health', async () => ({ status: 'ok', service: 'tenant-service' }));
  app.get('/ready', async (_req, reply) => {
    const dbHealth = await dbClient.healthCheck();
    if (!dbHealth.healthy) {
      return reply.status(503).send({ status: 'not_ready', database: dbHealth });
    }
    return { status: 'ready', database: dbHealth };
  });

  const dbContext = new TenantDatabaseContext(dbClient);
  await app.register(
    async (scoped) => {
      await registerTenantModule(scoped, {
        dbContext,
        platformAdminApiKey: env.PLATFORM_ADMIN_API_KEY,
        domainVerificationExpiryHours: env.DOMAIN_VERIFICATION_EXPIRY_HOURS,
        domainRevalidationIntervalDays: env.DOMAIN_REVALIDATION_INTERVAL_DAYS,
        dnsResolverTimeoutMs: env.DNS_RESOLVER_TIMEOUT_MS,
        dnsResolver: options.dnsResolver,
      });
    },
    { prefix: env.API_PREFIX },
  );

  if (ownsDb) {
    app.addHook('onClose', async () => {
      await dbClient.close();
    });
  }

  return { app, dbClient };
}
