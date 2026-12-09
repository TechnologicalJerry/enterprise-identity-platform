import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { createAuthorizationGuards } from '../authorization-guard.js';
import { registerFastifyCoreFoundation } from '../fastify-foundation.js';

describe('Fastify Authorization Guards', () => {
  it('enforces requirePermission, requireAnyPermission, requireAllPermissions, requireRole, and cross-tenant isolation', async () => {
    const deniedAudits: string[] = [];
    const guards = createAuthorizationGuards({
      platformAdminApiKey: 'platform-admin-key-32-characters-min',
      resolver: {
        async authenticateToken(token) {
          if (token === 'tenant-a-user') {
            return {
              userId: 'u-a',
              tenantId: '11111111-1111-4111-8111-111111111111',
              sessionId: 's-a',
            };
          }
          throw new Error('bad token');
        },
        async resolveEffectiveAccess() {
          return {
            roles: ['identity-admin'],
            permissions: ['identity.users.read', 'identity.users.create'],
          };
        },
        async recordDeniedDecision(input) {
          deniedAudits.push(`${input.reason}:${input.required}`);
        },
      },
    });

    const app = Fastify();
    registerFastifyCoreFoundation(app);

    app.get(
      '/tenants/:tenantId/users',
      { preHandler: [guards.requirePermission('identity.users.read')] },
      async () => ({ ok: true }),
    );
    app.post(
      '/tenants/:tenantId/roles',
      { preHandler: [guards.requirePermission('identity.permissions.manage')] },
      async () => ({ ok: true }),
    );
    app.get(
      '/tenants/:tenantId/any',
      { preHandler: [guards.requireAnyPermission(['tenant.delete', 'identity.users.create'])] },
      async () => ({ ok: true }),
    );
    app.get(
      '/tenants/:tenantId/all',
      {
        preHandler: [
          guards.requireAllPermissions(['identity.users.read', 'identity.users.deactivate']),
        ],
      },
      async () => ({ ok: true }),
    );
    app.get(
      '/tenants/:tenantId/role-only',
      { preHandler: [guards.requireRole('identity-admin')] },
      async () => ({ ok: true }),
    );

    await app.ready();

    // Allowed same-tenant permission
    const okRes = await app.inject({
      method: 'GET',
      url: '/tenants/11111111-1111-4111-8111-111111111111/users',
      headers: { authorization: 'Bearer tenant-a-user' },
    });
    expect(okRes.statusCode).toBe(200);

    // Allowed requireAnyPermission & requireRole
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/tenants/11111111-1111-4111-8111-111111111111/any',
          headers: { authorization: 'Bearer tenant-a-user' },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/tenants/11111111-1111-4111-8111-111111111111/role-only',
          headers: { authorization: 'Bearer tenant-a-user' },
        })
      ).statusCode,
    ).toBe(200);

    // Denied missing permission + requireAllPermissions
    const deniedPerm = await app.inject({
      method: 'POST',
      url: '/tenants/11111111-1111-4111-8111-111111111111/roles',
      headers: { authorization: 'Bearer tenant-a-user' },
    });
    expect(deniedPerm.statusCode).toBe(403);

    const deniedAll = await app.inject({
      method: 'GET',
      url: '/tenants/11111111-1111-4111-8111-111111111111/all',
      headers: { authorization: 'Bearer tenant-a-user' },
    });
    expect(deniedAll.statusCode).toBe(403);

    // Cross-tenant access denied even when user has identity.users.read in Tenant A
    const crossTenant = await app.inject({
      method: 'GET',
      url: '/tenants/22222222-2222-4222-8222-222222222222/users',
      headers: { authorization: 'Bearer tenant-a-user' },
    });
    expect(crossTenant.statusCode).toBe(403);
    expect(crossTenant.json()).toMatchObject({
      success: false,
      error: { code: 'TENANT_ISOLATION_VIOLATION' },
    });

    expect(deniedAudits).toContain('missing_required_authorization:identity.permissions.manage');
    expect(deniedAudits).toContain('cross_tenant_access_denied:identity.users.read');

    await app.close();
  });
});
