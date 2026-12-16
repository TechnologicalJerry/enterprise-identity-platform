import { createDatabaseClient, type DatabaseClient } from '@eip/database';
import { JwtTokenService, type SecretsManagerPort } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildGatewayApp } from '../../apps/api-gateway/src/app.js';
import { loadGatewayEnv } from '../../apps/api-gateway/src/config/env.js';

const ADMIN_KEY = 'test-platform-admin-key-32-chars!!';

function createStubDbClient(healthy: boolean): DatabaseClient {
  const realClient = createDatabaseClient({
    connectionString: 'postgres://eip_app:pw@localhost:5432/enterprise_identity',
    maxPoolSize: 1,
  });

  return {
    pool: realClient.pool,
    db: realClient.db,
    async healthCheck() {
      return healthy
        ? { healthy: true, latencyMs: 1 }
        : { healthy: false, latencyMs: 1, error: 'Database unavailable' };
    },
    async close() {
      await realClient.close();
    },
  };
}

function createMockSecretsManager(healthy: boolean): SecretsManagerPort {
  return {
    async readSecret() {
      return null;
    },
    async writeSecret() {
      return;
    },
    async deleteSecret() {
      return;
    },
    async healthCheck() {
      return { enabled: true, healthy, initialized: true, sealed: false };
    },
  };
}

describe('API Gateway Foundation, RBAC & SCIM 2.0 Discovery', () => {
  const env = loadGatewayEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    PLATFORM_ADMIN_API_KEY: ADMIN_KEY,
    DATABASE_URL: 'postgres://eip_app:pw@localhost:5432/enterprise_identity',
    REDIS_URL: 'redis://localhost:6379/0',
    OPENBAO_ENABLED: 'true',
  });

  let gateway: Awaited<ReturnType<typeof buildGatewayApp>>;
  let dbClient: DatabaseClient;

  beforeAll(async () => {
    dbClient = createStubDbClient(true);
    gateway = await buildGatewayApp({
      env,
      dbClient,
      secretsManager: createMockSecretsManager(true),
      disableRedis: true,
    });
    await gateway.app.ready();
  });

  afterAll(async () => {
    await gateway.app.close();
    await dbClient.close();
  });

  it('serves /health, /ready, and OpenAPI /docs/json including Phase 1-3 endpoints', async () => {
    const healthRes = await gateway.app.inject({
      method: 'GET',
      url: '/health',
      headers: { 'x-correlation-id': 'corr-test-123' },
    });
    expect(healthRes.statusCode).toBe(200);
    expect(healthRes.headers['x-correlation-id']).toBe('corr-test-123');
    expect(healthRes.json()).toMatchObject({ status: 'ok', service: 'api-gateway' });

    const readyRes = await gateway.app.inject({ method: 'GET', url: '/ready' });
    expect(readyRes.statusCode).toBe(200);

    const swaggerRes = await gateway.app.inject({ method: 'GET', url: '/docs/json' });
    expect(swaggerRes.statusCode).toBe(200);
    const spec = swaggerRes.json<{ openapi: string; paths: Record<string, unknown> }>();
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.paths['/api/v1/tenants']).toBeDefined();
    expect(spec.paths['/api/v1/tenants/{tenantId}/roles']).toBeDefined();
    expect(spec.paths['/api/v1/tenants/{tenantId}/group-mappings']).toBeDefined();
    expect(spec.paths['/api/v1/tenants/{tenantId}/attribute-mappings']).toBeDefined();
    expect(spec.paths['/api/v1/tenants/{tenantId}/scim-tokens']).toBeDefined();
    expect(spec.paths['/scim/v2/Users']).toBeDefined();
    expect(spec.paths['/scim/v2/Groups']).toBeDefined();
    expect(spec.paths['/scim/v2/ServiceProviderConfig']).toBeDefined();
  });

  it('serves SCIM 2.0 discovery endpoints and enforces SCIM bearer auth on /scim/v2/Users', async () => {
    const spc = await gateway.app.inject({
      method: 'GET',
      url: '/scim/v2/ServiceProviderConfig',
    });
    expect(spc.statusCode).toBe(200);
    expect(spc.headers['content-type']).toContain('application/scim+json');
    expect(spc.json()).toMatchObject({
      patch: { supported: true },
      filter: { supported: true, maxResults: 100 },
      bulk: { supported: false },
    });

    const schemas = await gateway.app.inject({ method: 'GET', url: '/scim/v2/Schemas' });
    expect(schemas.statusCode).toBe(200);
    expect(schemas.json<{ totalResults: number }>().totalResults).toBe(3);

    const unauthScim = await gateway.app.inject({ method: 'GET', url: '/scim/v2/Users' });
    expect(unauthScim.statusCode).toBe(401);
    expect(unauthScim.json()).toMatchObject({
      schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
      status: '401',
    });
  });

  it('returns 503 on /ready when database check fails', async () => {
    const degradedDb = createStubDbClient(false);
    const degraded = await buildGatewayApp({
      env,
      dbClient: degradedDb,
      secretsManager: createMockSecretsManager(true),
      disableRedis: true,
    });
    await degraded.app.ready();

    const res = await degraded.app.inject({ method: 'GET', url: '/ready' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toMatchObject({ status: 'not_ready' });

    await degraded.app.close();
    await degradedDb.close();
  });

  it('enforces platform admin credentials, RBAC rejection, and rejects mismatched x-tenant-id', async () => {
    const unauth = await gateway.app.inject({ method: 'GET', url: '/api/v1/tenants' });
    expect(unauth.statusCode).toBe(401);

    const forbidden = await gateway.app.inject({
      method: 'GET',
      url: '/api/v1/tenants',
      headers: { 'x-platform-api-key': 'wrong-key' },
    });
    expect(forbidden.statusCode).toBe(403);

    const mismatch = await gateway.app.inject({
      method: 'GET',
      url: '/api/v1/tenants/11111111-1111-4111-8111-111111111111',
      headers: {
        'x-platform-api-key': ADMIN_KEY,
        'x-tenant-id': '22222222-2222-4222-8222-222222222222',
      },
    });
    expect(mismatch.statusCode).toBe(403);
    expect(mismatch.json()).toMatchObject({
      success: false,
      error: { code: 'TENANT_ISOLATION_VIOLATION' },
    });

    // Tampered JWT bearer is rejected with 401 on protected RBAC endpoints
    const jwt = new JwtTokenService({
      signingSecret: 'different-secret-that-must-fail-validation-32chars!',
      issuer: env.JWT_ISSUER,
      audience: env.JWT_AUDIENCE,
      accessTokenTtlSeconds: 900,
    });
    const badToken = await jwt.signAccessToken({
      sub: '11111111-1111-4111-8111-111111111111',
      tid: '22222222-2222-4222-8222-222222222222',
      sid: '33333333-3333-4333-8333-333333333333',
      authMethod: 'LOCAL',
      mfa: false,
    });
    const deniedJwt = await gateway.app.inject({
      method: 'GET',
      url: '/api/v1/tenants/22222222-2222-4222-8222-222222222222/roles',
      headers: { authorization: `Bearer ${badToken.token}` },
    });
    expect(deniedJwt.statusCode).toBe(401);
  });

  it('validates TrustedTenantContext boundaries', () => {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: '11111111-1111-4111-8111-111111111111',
      source: 'platform_admin',
      correlationId: 'corr-1',
    });
    expect(() => {
      ctx.assertMatchesTenant('22222222-2222-4222-8222-222222222222');
    }).toThrow(/Tenant context mismatch/);
  });
});
