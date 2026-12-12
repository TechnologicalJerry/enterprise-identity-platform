import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { TenantController } from '../controllers/tenant.controller.js';
import {
  createTenantBodySchema,
  listTenantsQuerySchema,
  tenantIdParamSchema,
  tenantListResponseSchema,
  tenantResponseSchema,
  tenantSettingsResponseSchema,
  transitionTenantStatusBodySchema,
  updateTenantBodySchema,
  updateTenantSettingsBodySchema,
} from '../schemas/tenant.schemas.js';

export function registerTenantRoutes(
  fastify: FastifyInstance,
  controller: TenantController,
  guards: AuthorizationGuards,
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.post('/tenants', {
    preHandler: [guards.requirePermission('tenant.create')],
    schema: {
      tags: ['Tenants'],
      summary: 'Create a new enterprise tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      body: createTenantBodySchema,
      response: {
        201: tenantResponseSchema,
        400: apiErrorResponseSchema,
        401: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.create(req, reply, req.body),
  });

  app.get('/tenants', {
    preHandler: [guards.requirePermission('tenant.read')],
    schema: {
      tags: ['Tenants'],
      summary: 'List enterprise tenants',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      querystring: listTenantsQuerySchema,
      response: {
        200: tenantListResponseSchema,
        401: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.list(req, reply, req.query),
  });

  app.get('/tenants/:tenantId', {
    preHandler: [guards.requirePermission('tenant.read')],
    schema: {
      tags: ['Tenants'],
      summary: 'Get tenant and settings by ID',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      response: {
        200: tenantResponseSchema,
        401: apiErrorResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.getById(req, reply, req.params.tenantId),
  });

  app.patch('/tenants/:tenantId', {
    preHandler: [guards.requirePermission('tenant.update')],
    schema: {
      tags: ['Tenants'],
      summary: 'Update tenant details',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      body: updateTenantBodySchema,
      response: {
        200: tenantResponseSchema,
        400: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.update(req, reply, req.params.tenantId, req.body),
  });

  app.post('/tenants/:tenantId/status', {
    preHandler: [guards.requirePermission('tenant.delete')],
    schema: {
      tags: ['Tenants'],
      summary: 'Transition tenant lifecycle status',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      body: transitionTenantStatusBodySchema,
      response: {
        200: tenantResponseSchema,
        422: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.transitionStatus(req, reply, req.params.tenantId, req.body),
  });

  app.patch('/tenants/:tenantId/settings', {
    preHandler: [guards.requirePermission('tenant.update')],
    schema: {
      tags: ['Tenants'],
      summary: 'Update tenant authentication and session settings',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      body: updateTenantSettingsBodySchema,
      response: {
        200: tenantSettingsResponseSchema,
        404: apiErrorResponseSchema,
        422: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.updateSettings(req, reply, req.params.tenantId, req.body),
  });
}
