import { parseCorsOrigins } from '@eip/config';
import { createDatabaseClient, TenantDatabaseContext, type DatabaseClient } from '@eip/database';
import { createLoggerOptions } from '@eip/logger';
import { registerFastifyCoreFoundation } from '@eip/validation';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import type { ProvisioningServiceEnv } from './config/env.js';
import {
  createProvisioningServiceContainer,
  registerProvisioningAdminModule,
  registerScimProtocolModule,
} from './module.js';

export async function buildProvisioningServiceApp(options: {
  readonly env: ProvisioningServiceEnv;
  readonly dbClient?: DatabaseClient | undefined;
}): Promise<{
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
      serviceName: 'provisioning-service',
      level: env.LOG_LEVEL,
      pretty: env.LOG_PRETTY,
    }),
    trustProxy: true,
  });

  registerFastifyCoreFoundation(app);
  await app.register(helmet);
  await app.register(cors, { origin: parseCorsOrigins(env.CORS_ORIGINS), credentials: true });
  await app.register(cookie, { secret: env.COOKIE_SECRET });
  await app.register(rateLimit, {
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW_MS,
  });

  app.get('/health', async () => ({ status: 'ok', service: 'provisioning-service' }));

  const dbContext = new TenantDatabaseContext(dbClient);
  const container = createProvisioningServiceContainer({
    dbContext,
    publicBaseUrl: env.PUBLIC_BASE_URL,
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

  await app.register(
    async (scoped) => {
      await registerProvisioningAdminModule(scoped, {
        container,
        dbContext,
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
    },
    { prefix: env.API_PREFIX },
  );

  await app.register(
    async (scimScope) => {
      await registerScimProtocolModule(scimScope, container, env.PUBLIC_BASE_URL);
    },
    { prefix: '/scim/v2' },
  );

  if (ownsDb) {
    app.addHook('onClose', async () => {
      await dbClient.close();
    });
  }

  return { app, dbClient };
}
