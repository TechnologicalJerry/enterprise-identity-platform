import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { IdentityController } from '../controllers/identity.controller.js';
import {
  auditEventListResponseSchema,
  authTokenResponseSchema,
  createUserBodySchema,
  currentAuthUserResponseSchema,
  externalIdentityResponseSchema,
  linkExternalIdentityBodySchema,
  listAuditQuerySchema,
  listUsersQuerySchema,
  localLoginBodySchema,
  logoutResponseSchema,
  refreshTokenBodySchema,
  sessionListResponseSchema,
  sessionOnlyParamSchema,
  sessionRevokeResponseSchema,
  tenantOnlyParamSchema,
  tenantUserParamsSchema,
  transitionUserStatusBodySchema,
  updateUserBodySchema,
  userListResponseSchema,
  userResponseSchema,
  userWithIdentitiesResponseSchema,
} from '../schemas/identity.schemas.js';

export function registerIdentityRoutes(
  fastify: FastifyInstance,
  controller: IdentityController,
  deps: {
    guards: AuthorizationGuards;
    requireAuthPreHandler: (request: FastifyRequest) => Promise<void>;
    authRateLimitMax: number;
    authRateLimitWindowMs: number;
  },
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  // Tenant User Management (RBAC Guarded)
  app.post('/tenants/:tenantId/users', {
    preHandler: [deps.guards.requirePermission('identity.users.create')],
    schema: {
      tags: ['Users'],
      summary: 'Create a tenant-scoped user',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyParamSchema,
      body: createUserBodySchema,
      response: {
        201: userResponseSchema,
        400: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.createUser(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/users', {
    preHandler: [deps.guards.requirePermission('identity.users.read')],
    schema: {
      tags: ['Users'],
      summary: 'List users within a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyParamSchema,
      querystring: listUsersQuerySchema,
      response: { 200: userListResponseSchema },
    },
    handler: (req, reply) => controller.listUsers(req, reply, req.params.tenantId, req.query),
  });

  app.get('/tenants/:tenantId/users/:userId', {
    preHandler: [deps.guards.requirePermission('identity.users.read')],
    schema: {
      tags: ['Users'],
      summary: 'Get user profile and linked external identities',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserParamsSchema,
      response: {
        200: userWithIdentitiesResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.getUser(req, reply, req.params),
  });

  app.patch('/tenants/:tenantId/users/:userId', {
    preHandler: [deps.guards.requirePermission('identity.users.update')],
    schema: {
      tags: ['Users'],
      summary: 'Update user profile or local password',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserParamsSchema,
      body: updateUserBodySchema,
      response: {
        200: userResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.updateUser(req, reply, req.params, req.body),
  });

  app.post('/tenants/:tenantId/users/:userId/status', {
    preHandler: [deps.guards.requirePermission('identity.users.deactivate')],
    schema: {
      tags: ['Users'],
      summary: 'Activate, disable, or delete a user (revoking active sessions on disable/delete)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserParamsSchema,
      body: transitionUserStatusBodySchema,
      response: {
        200: userResponseSchema,
        404: apiErrorResponseSchema,
        422: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.transitionUserStatus(req, reply, req.params, req.body),
  });

  app.post('/tenants/:tenantId/users/:userId/external-identities', {
    preHandler: [deps.guards.requirePermission('identity.users.update')],
    schema: {
      tags: ['Users'],
      summary: 'Link an external identity provider subject to an existing user',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserParamsSchema,
      body: linkExternalIdentityBodySchema,
      response: {
        201: externalIdentityResponseSchema,
        404: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.linkExternalIdentity(req, reply, req.params, req.body),
  });

  app.get('/tenants/:tenantId/audit-events', {
    preHandler: [deps.guards.requirePermission('identity.audit.read')],
    schema: {
      tags: ['Audit'],
      summary: 'List authentication and identity audit events for a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyParamSchema,
      querystring: listAuditQuerySchema,
      response: { 200: auditEventListResponseSchema },
    },
    handler: (req, reply) =>
      controller.listAuthAuditEvents(req, reply, req.params.tenantId, req.query),
  });

  // Authentication & Session Endpoints
  app.post('/auth/local/login', {
    config: {
      rateLimit: {
        max: deps.authRateLimitMax,
        timeWindow: deps.authRateLimitWindowMs,
      },
    },
    schema: {
      tags: ['Authentication'],
      summary: 'Authenticate locally with email and password (Argon2id)',
      body: localLoginBodySchema,
      response: {
        200: authTokenResponseSchema,
        401: apiErrorResponseSchema,
        403: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.localLogin(req, reply, req.body),
  });

  app.post('/auth/token/refresh', {
    config: {
      rateLimit: {
        max: deps.authRateLimitMax,
        timeWindow: deps.authRateLimitWindowMs,
      },
    },
    schema: {
      tags: ['Authentication'],
      summary: 'Rotate refresh token and issue a new access token (with reuse detection)',
      body: refreshTokenBodySchema.default({}),
      response: {
        200: authTokenResponseSchema,
        401: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.refreshToken(req, reply, req.body),
  });

  app.post('/auth/logout', {
    preHandler: [deps.requireAuthPreHandler],
    schema: {
      tags: ['Authentication'],
      summary: 'Logout current session and clear auth cookies',
      security: [{ bearerAuth: [] }],
      response: {
        200: logoutResponseSchema,
        401: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.logout(req, reply),
  });

  app.get('/auth/me', {
    preHandler: [deps.requireAuthPreHandler],
    schema: {
      tags: ['Authentication'],
      summary: 'Get authenticated user and session context',
      security: [{ bearerAuth: [] }],
      response: {
        200: currentAuthUserResponseSchema,
        401: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.me(req, reply),
  });

  app.get('/auth/sessions', {
    preHandler: [deps.requireAuthPreHandler],
    schema: {
      tags: ['Authentication'],
      summary: 'List sessions for the authenticated user',
      security: [{ bearerAuth: [] }],
      response: {
        200: sessionListResponseSchema,
        401: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.listMySessions(req, reply),
  });

  app.post('/auth/sessions/:sessionId/revoke', {
    preHandler: [deps.requireAuthPreHandler],
    schema: {
      tags: ['Authentication'],
      summary: 'Revoke an active session belonging to the authenticated user',
      security: [{ bearerAuth: [] }],
      params: sessionOnlyParamSchema,
      response: {
        200: sessionRevokeResponseSchema,
        401: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.revokeMySession(req, reply, req.params.sessionId),
  });
}
