import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hasZodFastifySchemaValidationErrors } from 'fastify-type-provider-zod';
import { ScimProtocolError } from '../../domain/errors/scim.errors.js';
import type { ManageScimTokensUseCase } from '../../application/use-cases/manage-scim-tokens.use-case.js';
import type { ProvisioningController } from '../controllers/provisioning.controller.js';
import {
  createdScimTokenResponseSchema,
  createScimTokenBodySchema,
  historyListResponseSchema,
  historyQuerySchema,
  scimAttributesQuerySchema,
  scimGroupBodySchema,
  scimIdParamSchema,
  scimListQuerySchema,
  scimPatchBodySchema,
  scimSchemaIdParamSchema,
  scimTokenListResponseSchema,
  scimTokenRevokedResponseSchema,
  scimUserBodySchema,
  tenantScimParamSchema,
  tenantScimTokenParamSchema,
} from '../schemas/provisioning.schemas.js';

export function registerProvisioningAdminRoutes(
  fastify: FastifyInstance,
  controller: ProvisioningController,
  guards: AuthorizationGuards,
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.post('/tenants/:tenantId/scim-tokens', {
    preHandler: [guards.requirePermission('identity.scim.manage')],
    schema: {
      tags: ['SCIM Administration'],
      summary: 'Create a tenant-scoped SCIM 2.0 bearer token (plaintext returned once)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantScimParamSchema,
      body: createScimTokenBodySchema,
      response: { 201: createdScimTokenResponseSchema },
    },
    handler: (req, reply) => controller.createToken(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/scim-tokens', {
    preHandler: [guards.requirePermission('identity.scim.manage')],
    schema: {
      tags: ['SCIM Administration'],
      summary: 'List SCIM tokens for a tenant (hashes never returned)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantScimParamSchema,
      response: { 200: scimTokenListResponseSchema },
    },
    handler: (req, reply) => controller.listTokens(req, reply, req.params.tenantId),
  });

  app.post('/tenants/:tenantId/scim-tokens/:tokenId/revoke', {
    preHandler: [guards.requirePermission('identity.scim.manage')],
    schema: {
      tags: ['SCIM Administration'],
      summary: 'Revoke a SCIM 2.0 bearer token',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantScimTokenParamSchema,
      response: { 200: scimTokenRevokedResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.revokeToken(req, reply, req.params),
  });

  app.get('/tenants/:tenantId/provisioning-history', {
    preHandler: [guards.requireAnyPermission(['identity.users.provision', 'identity.audit.read'])],
    schema: {
      tags: ['SCIM Administration'],
      summary: 'List SCIM and JIT provisioning history for a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantScimParamSchema,
      querystring: historyQuerySchema,
      response: { 200: historyListResponseSchema },
    },
    handler: (req, reply) => controller.listHistory(req, reply, req.params.tenantId, req.query),
  });
}

export function registerScimProtocolRoutes(
  fastify: FastifyInstance,
  controller: ProvisioningController,
  tokenAuthenticator: ManageScimTokensUseCase,
): void {
  fastify.addContentTypeParser(
    'application/scim+json',
    { parseAs: 'string' },
    (_req, body, done) => {
      try {
        const parsed = body === '' ? {} : (JSON.parse(body as string) as unknown);
        done(null, parsed);
      } catch (err) {
        done(err as Error, undefined);
      }
    },
  );

  fastify.setErrorHandler(
    (error: FastifyError | Error, request: FastifyRequest, reply: FastifyReply) => {
      if (error instanceof ScimProtocolError) {
        return reply
          .status(error.statusCode)
          .type('application/scim+json')
          .send(error.toScimBody());
      }
      if (hasZodFastifySchemaValidationErrors(error)) {
        return reply
          .status(400)
          .type('application/scim+json')
          .send({
            schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
            status: '400',
            scimType: 'invalidSyntax',
            detail: error.validation.map((v) => v.message).join('; '),
          });
      }
      const statusCode =
        typeof (error as FastifyError).statusCode === 'number'
          ? ((error as FastifyError).statusCode ?? 500)
          : 500;
      if (statusCode >= 500) {
        request.log.error({ err: error }, 'SCIM protocol internal error');
      }
      return reply
        .status(statusCode)
        .type('application/scim+json')
        .send({
          schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
          status: String(statusCode),
          detail: statusCode >= 500 ? 'Internal SCIM server error' : error.message,
        });
    },
  );

  async function requireScimBearer(request: FastifyRequest): Promise<void> {
    const auth = request.headers.authorization;
    if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) {
      throw new ScimProtocolError(401, 'Missing SCIM Bearer token');
    }
    const rawToken = auth.slice('Bearer '.length).trim();
    if (!rawToken) {
      throw new ScimProtocolError(401, 'Empty SCIM Bearer token');
    }
    try {
      request.scimTenantContext = await tokenAuthenticator.authenticateBearerToken(
        rawToken,
        request.correlationId,
      );
    } catch {
      throw new ScimProtocolError(401, 'Invalid, expired, or revoked SCIM Bearer token');
    }
  }

  const app = fastify.withTypeProvider<ZodTypeProvider>();

  // SCIM Discovery Endpoints (RFC 7644 Section 4)
  app.get('/ServiceProviderConfig', {
    schema: { tags: ['SCIM 2.0'], summary: 'SCIM 2.0 ServiceProviderConfig' },
    handler: (req, reply) => controller.serviceProviderConfig(req, reply),
  });
  app.get('/Schemas', {
    schema: { tags: ['SCIM 2.0'], summary: 'SCIM 2.0 Schemas' },
    handler: (req, reply) => controller.schemas(req, reply),
  });
  app.get('/Schemas/:id', {
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'SCIM 2.0 Schema by ID',
      params: scimSchemaIdParamSchema,
    },
    handler: (req, reply) => controller.schemaById(req, reply, req.params.id),
  });
  app.get('/ResourceTypes', {
    schema: { tags: ['SCIM 2.0'], summary: 'SCIM 2.0 ResourceTypes' },
    handler: (req, reply) => controller.resourceTypes(req, reply),
  });
  app.get('/ResourceTypes/:id', {
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'SCIM 2.0 ResourceType by ID',
      params: scimSchemaIdParamSchema,
    },
    handler: (req, reply) => controller.resourceTypeById(req, reply, req.params.id),
  });

  // SCIM Users
  app.post('/Users', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Create SCIM 2.0 User',
      security: [{ scimBearerAuth: [] }],
      body: scimUserBodySchema,
    },
    handler: (req, reply) => controller.createScimUser(req, reply, req.body),
  });
  app.get('/Users', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Search/List SCIM 2.0 Users with filtering and pagination',
      security: [{ scimBearerAuth: [] }],
      querystring: scimListQuerySchema,
    },
    handler: (req, reply) => controller.listScimUsers(req, reply, req.query),
  });
  app.get('/Users/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Get SCIM 2.0 User by ID',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      querystring: scimAttributesQuerySchema,
    },
    handler: (req, reply) => controller.getScimUser(req, reply, req.params.id, req.query),
  });
  app.put('/Users/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Replace SCIM 2.0 User',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      body: scimUserBodySchema,
    },
    handler: (req, reply) => controller.replaceScimUser(req, reply, req.params.id, req.body),
  });
  app.patch('/Users/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Patch SCIM 2.0 User atomically',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      body: scimPatchBodySchema,
    },
    handler: (req, reply) => controller.patchScimUser(req, reply, req.params.id, req.body),
  });
  app.delete('/Users/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Deprovision/Delete SCIM 2.0 User',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
    },
    handler: (req, reply) => controller.deleteScimUser(req, reply, req.params.id),
  });

  // SCIM Groups
  app.post('/Groups', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Create SCIM 2.0 Group',
      security: [{ scimBearerAuth: [] }],
      body: scimGroupBodySchema,
    },
    handler: (req, reply) => controller.createScimGroup(req, reply, req.body),
  });
  app.get('/Groups', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Search/List SCIM 2.0 Groups with filtering and pagination',
      security: [{ scimBearerAuth: [] }],
      querystring: scimListQuerySchema,
    },
    handler: (req, reply) => controller.listScimGroups(req, reply, req.query),
  });
  app.get('/Groups/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Get SCIM 2.0 Group by ID',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      querystring: scimAttributesQuerySchema,
    },
    handler: (req, reply) => controller.getScimGroup(req, reply, req.params.id, req.query),
  });
  app.put('/Groups/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Replace SCIM 2.0 Group and memberships',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      body: scimGroupBodySchema,
    },
    handler: (req, reply) => controller.replaceScimGroup(req, reply, req.params.id, req.body),
  });
  app.patch('/Groups/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Patch SCIM 2.0 Group atomically (displayName & members)',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
      body: scimPatchBodySchema,
    },
    handler: (req, reply) => controller.patchScimGroup(req, reply, req.params.id, req.body),
  });
  app.delete('/Groups/:id', {
    preHandler: [requireScimBearer],
    schema: {
      tags: ['SCIM 2.0'],
      summary: 'Delete SCIM 2.0 Group and reconcile member roles',
      security: [{ scimBearerAuth: [] }],
      params: scimIdParamSchema,
    },
    handler: (req, reply) => controller.deleteScimGroup(req, reply, req.params.id),
  });
}
