import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { AuthorizationController } from '../controllers/authorization.controller.js';
import {
  assignedResponseSchema,
  assignRoleBodySchema,
  attributeMappingListResponseSchema,
  attributeMappingResponseSchema,
  createAttributeMappingBodySchema,
  createGroupMappingBodySchema,
  createRoleBodySchema,
  deletedResponseSchema,
  effectiveAccessResponseSchema,
  filterProviderQuerySchema,
  groupMappingListResponseSchema,
  groupMappingResponseSchema,
  permissionsResponseSchema,
  removedResponseSchema,
  roleListResponseSchema,
  roleResponseSchema,
  tenantMappingParamsSchema,
  tenantOnlyAuthzSchema,
  tenantRoleParamsSchema,
  tenantUserOnlyAuthzSchema,
  tenantUserRoleParamsSchema,
  updateAttributeMappingBodySchema,
  updateGroupMappingBodySchema,
  updateRoleBodySchema,
  userRolesResponseSchema,
} from '../schemas/authorization.schemas.js';

export function registerAuthorizationRoutes(
  fastify: FastifyInstance,
  controller: AuthorizationController,
  guards: AuthorizationGuards,
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get('/permissions', {
    preHandler: [
      guards.requireAnyPermission([
        'identity.permissions.manage',
        'identity.roles.assign',
        'tenant.read',
      ]),
    ],
    schema: {
      tags: ['Authorization'],
      summary: 'List all registered granular permissions',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      response: { 200: permissionsResponseSchema },
    },
    handler: (req, reply) => controller.listPermissions(req, reply),
  });

  app.get('/auth/permissions', {
    preHandler: [guards.requirePermission('tenant.read')],
    schema: {
      tags: ['Authorization'],
      summary: 'Get effective roles and permissions for the authenticated user',
      security: [{ bearerAuth: [] }],
      response: { 200: effectiveAccessResponseSchema, 401: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.myEffectiveAccess(req, reply),
  });

  app.get('/tenants/:tenantId/roles', {
    preHandler: [
      guards.requireAnyPermission(['identity.permissions.manage', 'identity.roles.assign']),
    ],
    schema: {
      tags: ['Authorization'],
      summary: 'List system and custom roles available to a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      response: { 200: roleListResponseSchema },
    },
    handler: (req, reply) => controller.listRoles(req, reply, req.params.tenantId),
  });

  app.get('/tenants/:tenantId/roles/:roleId', {
    preHandler: [
      guards.requireAnyPermission(['identity.permissions.manage', 'identity.roles.assign']),
    ],
    schema: {
      tags: ['Authorization'],
      summary: 'Get role and its assigned permissions',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantRoleParamsSchema,
      response: { 200: roleResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.getRole(req, reply, req.params),
  });

  app.post('/tenants/:tenantId/roles', {
    preHandler: [guards.requirePermission('identity.permissions.manage')],
    schema: {
      tags: ['Authorization'],
      summary: 'Create a custom tenant-scoped role',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      body: createRoleBodySchema,
      response: {
        201: roleResponseSchema,
        403: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.createRole(req, reply, req.params.tenantId, req.body),
  });

  app.patch('/tenants/:tenantId/roles/:roleId', {
    preHandler: [guards.requirePermission('identity.permissions.manage')],
    schema: {
      tags: ['Authorization'],
      summary: 'Update a custom tenant role (system roles protected)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantRoleParamsSchema,
      body: updateRoleBodySchema,
      response: {
        200: roleResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.updateRole(req, reply, req.params, req.body),
  });

  app.delete('/tenants/:tenantId/roles/:roleId', {
    preHandler: [guards.requirePermission('identity.permissions.manage')],
    schema: {
      tags: ['Authorization'],
      summary: 'Delete a custom tenant role (system roles protected)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantRoleParamsSchema,
      response: {
        200: deletedResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.deleteRole(req, reply, req.params),
  });

  app.get('/tenants/:tenantId/users/:userId/roles', {
    preHandler: [guards.requireAnyPermission(['identity.roles.assign', 'identity.users.read'])],
    schema: {
      tags: ['Authorization'],
      summary: 'List role assignments for a user (manual and group-mapped)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserOnlyAuthzSchema,
      response: { 200: userRolesResponseSchema },
    },
    handler: (req, reply) => controller.listUserRoles(req, reply, req.params),
  });

  app.post('/tenants/:tenantId/users/:userId/roles', {
    preHandler: [guards.requirePermission('identity.roles.assign')],
    schema: {
      tags: ['Authorization'],
      summary: 'Assign a role to a user (with privilege escalation prevention)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserOnlyAuthzSchema,
      body: assignRoleBodySchema,
      response: {
        201: assignedResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.assignRole(req, reply, req.params, req.body),
  });

  app.delete('/tenants/:tenantId/users/:userId/roles/:roleId', {
    preHandler: [guards.requirePermission('identity.roles.assign')],
    schema: {
      tags: ['Authorization'],
      summary: 'Remove a manual role assignment from a user',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantUserRoleParamsSchema,
      response: {
        200: removedResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.removeRole(req, reply, req.params),
  });

  // External Group-to-Role Mappings
  app.post('/tenants/:tenantId/group-mappings', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Create an external group-to-role mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      body: createGroupMappingBodySchema,
      response: { 201: groupMappingResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) =>
      controller.createGroupMapping(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/group-mappings', {
    preHandler: [
      guards.requireAnyPermission(['identity.mappings.manage', 'identity.groups.manage']),
    ],
    schema: {
      tags: ['Mappings'],
      summary: 'List external group-to-role mapping rules',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      querystring: filterProviderQuerySchema,
      response: { 200: groupMappingListResponseSchema },
    },
    handler: (req, reply) =>
      controller.listGroupMappings(req, reply, req.params.tenantId, req.query),
  });

  app.patch('/tenants/:tenantId/group-mappings/:mappingId', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Update an external group-to-role mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantMappingParamsSchema,
      body: updateGroupMappingBodySchema,
      response: { 200: groupMappingResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.updateGroupMapping(req, reply, req.params, req.body),
  });

  app.delete('/tenants/:tenantId/group-mappings/:mappingId', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Delete an external group-to-role mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantMappingParamsSchema,
      response: { 200: deletedResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.deleteGroupMapping(req, reply, req.params),
  });

  // Identity Attribute Mappings
  app.post('/tenants/:tenantId/attribute-mappings', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Create an external identity attribute mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      body: createAttributeMappingBodySchema,
      response: { 201: attributeMappingResponseSchema },
    },
    handler: (req, reply) =>
      controller.createAttributeMapping(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/attribute-mappings', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'List external identity attribute mapping rules',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantOnlyAuthzSchema,
      querystring: filterProviderQuerySchema,
      response: { 200: attributeMappingListResponseSchema },
    },
    handler: (req, reply) =>
      controller.listAttributeMappings(req, reply, req.params.tenantId, req.query),
  });

  app.patch('/tenants/:tenantId/attribute-mappings/:mappingId', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Update an external identity attribute mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantMappingParamsSchema,
      body: updateAttributeMappingBodySchema,
      response: { 200: attributeMappingResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.updateAttributeMapping(req, reply, req.params, req.body),
  });

  app.delete('/tenants/:tenantId/attribute-mappings/:mappingId', {
    preHandler: [guards.requirePermission('identity.mappings.manage')],
    schema: {
      tags: ['Mappings'],
      summary: 'Delete an external identity attribute mapping rule',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantMappingParamsSchema,
      response: { 200: deletedResponseSchema, 404: apiErrorResponseSchema },
    },
    handler: (req, reply) => controller.deleteAttributeMapping(req, reply, req.params),
  });
}
