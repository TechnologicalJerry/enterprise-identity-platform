import { apiSuccessSchema, paginationQuerySchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';
import { AUTH_METHODS } from '../../domain/entities/tenant-settings.entity.js';
import { ISOLATION_TIERS, TENANT_STATUSES } from '../../domain/value-objects/tenant-status.vo.js';

export const tenantIdParamSchema = z.object({
  tenantId: uuidSchema,
});

export const createTenantBodySchema = z.object({
  name: z.string().min(2).max(200),
  slug: z
    .string()
    .min(3)
    .max(63)
    .regex(/^[a-z0-9-]+$/i),
  organizationName: z.string().min(2).max(200),
  isolationTier: z.enum(ISOLATION_TIERS).optional(),
});

export const updateTenantBodySchema = z
  .object({
    name: z.string().min(2).max(200).optional(),
    organizationName: z.string().min(2).max(200).optional(),
  })
  .refine((data) => data.name !== undefined || data.organizationName !== undefined, {
    error: 'At least one field must be provided for update',
  });

export const transitionTenantStatusBodySchema = z.object({
  status: z.enum(TENANT_STATUSES),
  reason: z.string().max(500).optional(),
});

export const listTenantsQuerySchema = paginationQuerySchema.extend({
  status: z.enum(TENANT_STATUSES).optional(),
});

export const updateTenantSettingsBodySchema = z.object({
  allowLocalAuth: z.boolean().optional(),
  enforceSso: z.boolean().optional(),
  requireMfa: z.boolean().optional(),
  allowedAuthMethods: z.array(z.enum(AUTH_METHODS)).min(1).optional(),
  sessionTtlSeconds: z.number().int().min(300).max(2_592_000).optional(),
  idleTimeoutSeconds: z.number().int().min(60).max(2_592_000).optional(),
  jitProvisioningEnabled: z.boolean().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export const tenantSettingsDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  allowLocalAuth: z.boolean(),
  enforceSso: z.boolean(),
  requireMfa: z.boolean(),
  allowedAuthMethods: z.array(z.enum(AUTH_METHODS)),
  sessionTtlSeconds: z.number().int(),
  idleTimeoutSeconds: z.number().int(),
  jitProvisioningEnabled: z.boolean(),
  metadata: z.record(z.string(), z.unknown()),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const tenantDtoSchema = z.object({
  id: uuidSchema,
  name: z.string(),
  slug: z.string(),
  organizationName: z.string(),
  status: z.enum(TENANT_STATUSES),
  isolationTier: z.enum(ISOLATION_TIERS),
  createdAt: z.string(),
  updatedAt: z.string(),
  deletedAt: z.string().nullable(),
  settings: tenantSettingsDtoSchema.optional(),
});

export const tenantResponseSchema = apiSuccessSchema(tenantDtoSchema);
export const tenantListResponseSchema = apiSuccessSchema(z.array(tenantDtoSchema));
export const tenantSettingsResponseSchema = apiSuccessSchema(tenantSettingsDtoSchema);
