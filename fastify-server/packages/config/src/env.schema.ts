import { z } from 'zod';

const booleanFromEnv = z.union([z.boolean(), z.string()]).transform((val) => {
  if (typeof val === 'boolean') return val;
  const normalized = val.trim().toLowerCase();
  return normalized === 'true' || normalized === '1' || normalized === 'yes';
});

export const baseEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  SERVICE_NAME: z.string().min(1).default('api-gateway'),
  HOST: z.string().min(1).default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  TENANT_SERVICE_PORT: z.coerce.number().int().min(1).max(65535).default(4001),
  IDENTITY_SERVICE_PORT: z.coerce.number().int().min(1).max(65535).default(4002),
  FEDERATION_SERVICE_PORT: z.coerce.number().int().min(1).max(65535).default(4003),
  PUBLIC_BASE_URL: z.url().default('http://localhost:4000'),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  LOG_PRETTY: booleanFromEnv.default(false),
  API_PREFIX: z.string().startsWith('/').default('/api/v1'),

  PLATFORM_ADMIN_API_KEY: z.string().min(16),
  CORS_ORIGINS: z.string().default('http://localhost:3000'),
  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(100),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),

  JWT_SIGNING_SECRET: z
    .string()
    .min(32)
    .default('dev-jwt-signing-secret-change-in-production-64-chars-minimum!!'),
  JWT_ISSUER: z.string().min(1).default('https://identity.enterprise.local'),
  JWT_AUDIENCE: z.string().min(1).default('enterprise-identity-api'),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(86400).default(900),
  REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(7),
  COOKIE_SECRET: z
    .string()
    .min(32)
    .default('dev-cookie-signing-secret-change-in-production-32chars!!'),
  COOKIE_SECURE: booleanFromEnv.default(false),
  AUTH_TRANSACTION_TTL_SECONDS: z.coerce.number().int().min(60).max(1800).default(600),
  ALLOW_PRIVATE_IDP_URLS: booleanFromEnv.default(false),
  IDP_HTTP_TIMEOUT_MS: z.coerce.number().int().min(1000).max(30000).default(8000),

  DATABASE_URL: z.string().min(1),
  DATABASE_MIGRATION_URL: z.string().min(1).optional(),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(200).default(20),
  DATABASE_SSL: booleanFromEnv.default(false),

  REDIS_URL: z.string().min(1),
  REDIS_KEY_PREFIX: z.string().default('eip:'),

  OPENBAO_ENABLED: booleanFromEnv.default(true),
  OPENBAO_ADDR: z.url().default('http://localhost:8200'),
  OPENBAO_TOKEN: z.string().optional(),
  OPENBAO_KV_MOUNT: z.string().min(1).default('secret'),
  OPENBAO_REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().default(5000),

  RABBITMQ_URL: z.string().min(1).optional(),

  DOMAIN_VERIFICATION_EXPIRY_HOURS: z.coerce.number().int().positive().default(168),
  DOMAIN_REVALIDATION_INTERVAL_DAYS: z.coerce.number().int().positive().default(30),
  DNS_RESOLVER_TIMEOUT_MS: z.coerce.number().int().positive().default(5000),
});

export type BaseEnv = z.infer<typeof baseEnvSchema>;
