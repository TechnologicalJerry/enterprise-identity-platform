import { apiSuccessSchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';
import {
  ALLOWED_ATTRIBUTE_TARGET_FIELDS,
  ATTRIBUTE_TRANSFORMATIONS,
} from '../../domain/entities/mapping.entity.js';
import { ASSIGNMENT_SOURCES, ROLE_SCOPES } from '../../domain/entities/role.entity.js';

export const tenantRoleParamsSchema = z.object({
  tenantId: uuidSchema,
  roleId: uuidSchema,
});

export const tenantUserRoleParamsSchema = z.object({
  tenantId: uuidSchema,
  userId: uuidSchema,
  roleId: uuidSchema,
});

export const tenantMappingParamsSchema = z.object({
  tenantId: uuidSchema,
  mappingId: uuidSchema,
});

export const tenantOnlyAuthzSchema = z.object({
  tenantId: uuidSchema,
});

export const tenantUserOnlyAuthzSchema = z.object({
  tenantId: uuidSchema,
  userId: uuidSchema,
});

export const createRoleBodySchema = z.object({
  slug: z.string().min(3).max(100),
  name: z.string().min(2).max(200),
  description: z.string().max(500).optional(),
  permissions: z.array(z.string().min(1)).min(1),
});

export const updateRoleBodySchema = z.object({
  name: z.string().min(2).max(200).optional(),
  description: z.string().max(500).optional(),
  permissions: z.array(z.string().min(1)).min(1).optional(),
});

export const assignRoleBodySchema = z.object({
  roleId: uuidSchema,
});

export const createGroupMappingBodySchema = z.object({
  providerId: uuidSchema.nullable().optional(),
  externalGroupIdentifier: z.string().min(1).max(512),
  groupId: uuidSchema.nullable().optional(),
  roleId: uuidSchema,
  priority: z.number().int().min(1).max(10000).default(100),
  enabled: z.boolean().default(true),
});

export const updateGroupMappingBodySchema = z.object({
  externalGroupIdentifier: z.string().min(1).max(512).optional(),
  roleId: uuidSchema.optional(),
  priority: z.number().int().min(1).max(10000).optional(),
  enabled: z.boolean().optional(),
});

export const createAttributeMappingBodySchema = z.object({
  providerId: uuidSchema,
  sourceAttribute: z.string().min(1).max(256),
  targetField: z.enum(ALLOWED_ATTRIBUTE_TARGET_FIELDS),
  required: z.boolean().default(false),
  defaultValue: z.string().nullable().optional(),
  transformation: z.enum(ATTRIBUTE_TRANSFORMATIONS).default('none'),
  enabled: z.boolean().default(true),
});

export const updateAttributeMappingBodySchema = z.object({
  sourceAttribute: z.string().min(1).max(256).optional(),
  targetField: z.enum(ALLOWED_ATTRIBUTE_TARGET_FIELDS).optional(),
  required: z.boolean().optional(),
  defaultValue: z.string().nullable().optional(),
  transformation: z.enum(ATTRIBUTE_TRANSFORMATIONS).optional(),
  enabled: z.boolean().optional(),
});

export const filterProviderQuerySchema = z.object({
  providerId: uuidSchema.optional(),
});

export const permissionDtoSchema = z.object({
  id: uuidSchema,
  key: z.string(),
  description: z.string(),
  scope: z.enum(ROLE_SCOPES),
});

export const roleDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema.nullable(),
  slug: z.string(),
  name: z.string(),
  description: z.string(),
  scope: z.enum(ROLE_SCOPES),
  isSystem: z.boolean(),
  permissions: z.array(z.string()),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const userRoleAssignmentDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  userId: uuidSchema,
  roleId: uuidSchema,
  roleSlug: z.string(),
  roleName: z.string(),
  assignmentSource: z.enum(ASSIGNMENT_SOURCES),
  sourceMappingId: uuidSchema.nullable(),
  assignedBy: uuidSchema.nullable(),
  createdAt: z.string(),
});

export const groupMappingDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  providerId: uuidSchema.nullable(),
  externalGroupIdentifier: z.string(),
  groupId: uuidSchema.nullable(),
  roleId: uuidSchema,
  priority: z.number().int(),
  enabled: z.boolean(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const attributeMappingDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  providerId: uuidSchema,
  sourceAttribute: z.string(),
  targetField: z.enum(ALLOWED_ATTRIBUTE_TARGET_FIELDS),
  required: z.boolean(),
  defaultValue: z.string().nullable(),
  transformation: z.enum(ATTRIBUTE_TRANSFORMATIONS),
  version: z.number().int(),
  enabled: z.boolean(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const permissionsResponseSchema = apiSuccessSchema(z.array(permissionDtoSchema));
export const roleResponseSchema = apiSuccessSchema(roleDtoSchema);
export const roleListResponseSchema = apiSuccessSchema(z.array(roleDtoSchema));
export const userRolesResponseSchema = apiSuccessSchema(z.array(userRoleAssignmentDtoSchema));
export const groupMappingResponseSchema = apiSuccessSchema(groupMappingDtoSchema);
export const groupMappingListResponseSchema = apiSuccessSchema(z.array(groupMappingDtoSchema));
export const attributeMappingResponseSchema = apiSuccessSchema(attributeMappingDtoSchema);
export const attributeMappingListResponseSchema = apiSuccessSchema(
  z.array(attributeMappingDtoSchema),
);
export const deletedResponseSchema = apiSuccessSchema(z.object({ deleted: z.boolean() }));
export const assignedResponseSchema = apiSuccessSchema(z.object({ assigned: z.boolean() }));
export const removedResponseSchema = apiSuccessSchema(z.object({ removed: z.boolean() }));
export const effectiveAccessResponseSchema = apiSuccessSchema(
  z.object({
    userId: uuidSchema,
    tenantId: uuidSchema,
    roles: z.array(z.string()),
    permissions: z.array(z.string()),
  }),
);
