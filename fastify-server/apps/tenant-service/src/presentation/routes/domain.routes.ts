import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { DomainController } from '../controllers/domain.controller.js';
import {
  domainDeleteResponseSchema,
  domainListResponseSchema,
  domainResolutionResponseSchema,
  domainResponseSchema,
  registerDomainBodySchema,
  resolveDomainQuerySchema,
  tenantDomainParamsSchema,
  verifyDomainBodySchema,
} from '../schemas/domain.schemas.js';
import { tenantIdParamSchema } from '../schemas/tenant.schemas.js';

export function registerDomainRoutes(
  fastify: FastifyInstance,
  controller: DomainController,
  guards: AuthorizationGuards,
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.post('/tenants/:tenantId/domains', {
    preHandler: [guards.requirePermission('identity.domains.create')],
    schema: {
      tags: ['Domains'],
      summary: 'Register a company domain and generate DNS TXT verification challenge',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      body: registerDomainBodySchema,
      response: {
        201: domainResponseSchema,
        400: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.register(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/domains', {
    preHandler: [
      guards.requireAnyPermission([
        'identity.domains.create',
        'identity.domains.verify',
        'tenant.read',
      ]),
    ],
    schema: {
      tags: ['Domains'],
      summary: 'List domains associated with a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdParamSchema,
      response: {
        200: domainListResponseSchema,
      },
    },
    handler: (req, reply) => controller.listByTenant(req, reply, req.params.tenantId),
  });

  app.post('/tenants/:tenantId/domains/:domainId/verify', {
    preHandler: [guards.requirePermission('identity.domains.verify')],
    schema: {
      tags: ['Domains'],
      summary: 'Verify domain ownership via DNS TXT record',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantDomainParamsSchema,
      body: verifyDomainBodySchema.default({}),
      response: {
        200: domainResponseSchema,
        404: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
        422: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.verify(req, reply, req.params, req.body),
  });

  app.post('/tenants/:tenantId/domains/:domainId/revalidate', {
    preHandler: [guards.requirePermission('identity.domains.verify')],
    schema: {
      tags: ['Domains'],
      summary: 'Revalidate DNS TXT ownership for an already-verified domain',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantDomainParamsSchema,
      response: {
        200: domainResponseSchema,
        404: apiErrorResponseSchema,
        422: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.revalidate(req, reply, req.params),
  });

  app.post('/tenants/:tenantId/domains/:domainId/challenge', {
    preHandler: [guards.requirePermission('identity.domains.verify')],
    schema: {
      tags: ['Domains'],
      summary: 'Regenerate DNS TXT verification challenge token',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantDomainParamsSchema,
      response: {
        200: domainResponseSchema,
        404: apiErrorResponseSchema,
        422: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.regenerateChallenge(req, reply, req.params),
  });

  app.delete('/tenants/:tenantId/domains/:domainId', {
    preHandler: [guards.requirePermission('identity.domains.create')],
    schema: {
      tags: ['Domains'],
      summary: 'Remove a domain from a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantDomainParamsSchema,
      response: {
        200: domainDeleteResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.delete(req, reply, req.params),
  });

  app.get('/domains/resolve', {
    schema: {
      tags: ['Domains'],
      summary: 'Resolve a verified domain or email address to an active tenant',
      querystring: resolveDomainQuerySchema,
      response: {
        200: domainResolutionResponseSchema,
        400: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.resolveVerified(req, reply, req.query),
  });
}
