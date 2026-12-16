import { parseCorsOrigins } from '@eip/config';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance } from 'fastify';
import type { Redis } from 'ioredis';
import type { ApiGatewayEnv } from '../../config/env.js';

export async function registerSecurityPlugins(
  fastify: FastifyInstance,
  env: ApiGatewayEnv,
  redisClient?: Redis,
): Promise<void> {
  await fastify.register(helmet, {
    contentSecurityPolicy: env.NODE_ENV === 'production',
  });

  await fastify.register(cors, {
    origin: parseCorsOrigins(env.CORS_ORIGINS),
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Platform-Api-Key',
      'X-Correlation-Id',
      'X-Tenant-Id',
    ],
  });

  await fastify.register(rateLimit, {
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW_MS,
    ...(redisClient ? { redis: redisClient } : {}),
  });
}
