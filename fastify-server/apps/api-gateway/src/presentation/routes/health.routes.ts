import type { DatabaseClient } from '@eip/database';
import { checkRedisHealth, type SecretsManagerPort } from '@eip/security';
import type { ZodTypeProvider } from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { Redis } from 'ioredis';
import { z } from 'zod';

export interface HealthRoutesDeps {
  readonly serviceName: string;
  readonly dbClient: DatabaseClient;
  readonly redisClient?: Redis | undefined;
  readonly secretsManager: SecretsManagerPort;
}

const livenessSchema = z.object({
  status: z.literal('ok'),
  service: z.string(),
  timestamp: z.string(),
});

const readinessSchema = z.object({
  status: z.enum(['ready', 'not_ready']),
  service: z.string(),
  timestamp: z.string(),
  checks: z.object({
    postgres: z.object({
      healthy: z.boolean(),
      latencyMs: z.number(),
      error: z.string().optional(),
    }),
    redis: z.object({
      healthy: z.boolean(),
      latencyMs: z.number(),
      error: z.string().optional(),
    }),
    openbao: z.object({
      enabled: z.boolean(),
      healthy: z.boolean(),
      initialized: z.boolean().optional(),
      sealed: z.boolean().optional(),
      error: z.string().optional(),
    }),
  }),
});

export function registerHealthRoutes(fastify: FastifyInstance, deps: HealthRoutesDeps): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get('/health', {
    schema: {
      tags: ['System'],
      summary: 'Liveness check',
      response: {
        200: livenessSchema,
      },
    },
    handler: async () => ({
      status: 'ok' as const,
      service: deps.serviceName,
      timestamp: new Date().toISOString(),
    }),
  });

  app.get('/ready', {
    schema: {
      tags: ['System'],
      summary: 'Readiness check across PostgreSQL, Redis, and OpenBao',
      response: {
        200: readinessSchema,
        503: readinessSchema,
      },
    },
    handler: async (_request, reply) => {
      const [postgres, redis, openbao] = await Promise.all([
        deps.dbClient.healthCheck(),
        deps.redisClient
          ? checkRedisHealth(deps.redisClient)
          : Promise.resolve({ healthy: true, latencyMs: 0 }),
        deps.secretsManager.healthCheck(),
      ]);

      const ready = postgres.healthy && redis.healthy && (!openbao.enabled || openbao.healthy);
      return reply.status(ready ? 200 : 503).send({
        status: ready ? ('ready' as const) : ('not_ready' as const),
        service: deps.serviceName,
        timestamp: new Date().toISOString(),
        checks: {
          postgres,
          redis,
          openbao,
        },
      });
    },
  });
}
