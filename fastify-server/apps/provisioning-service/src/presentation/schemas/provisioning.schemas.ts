import { apiSuccessSchema, paginationQuerySchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';

export const tenantScimParamSchema = z.object({
  tenantId: uuidSchema,
});

export const tenantScimTokenParamSchema = z.object({
  tenantId: uuidSchema,
  tokenId: uuidSchema,
});

export const createScimTokenBodySchema = z.object({
  name: z.string().min(2).max(200),
  expiresInDays: z.number().int().min(1).max(3650).optional(),
});

export const scimTokenSummarySchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  name: z.string(),
  tokenPrefix: z.string(),
  expiresAt: z.string().nullable(),
  lastUsedAt: z.string().nullable(),
  revokedAt: z.string().nullable(),
  createdAt: z.string(),
});

export const createdScimTokenResponseSchema = apiSuccessSchema(
  scimTokenSummarySchema.extend({ plainTextToken: z.string() }),
);
export const scimTokenListResponseSchema = apiSuccessSchema(z.array(scimTokenSummarySchema));
export const scimTokenRevokedResponseSchema = apiSuccessSchema(z.object({ revoked: z.boolean() }));

export const historyQuerySchema = paginationQuerySchema;
export const historyListResponseSchema = apiSuccessSchema(
  z.array(
    z.object({
      id: uuidSchema,
      tenantId: uuidSchema,
      source: z.enum(['SCIM', 'JIT', 'MANUAL']),
      operation: z.string(),
      resourceType: z.enum(['USER', 'GROUP', 'TOKEN']),
      resourceId: uuidSchema.nullable().optional(),
      externalId: z.string().nullable().optional(),
      status: z.enum(['SUCCESS', 'FAILED', 'RETRYABLE']),
      errorCode: z.string().nullable().optional(),
      errorMessage: z.string().nullable().optional(),
      correlationId: z.string().nullable().optional(),
      details: z.record(z.string(), z.unknown()).optional(),
      occurredAt: z.string(),
    }),
  ),
);

export const scimIdParamSchema = z.object({
  id: uuidSchema,
});

export const scimSchemaIdParamSchema = z.object({
  id: z.string().min(1),
});

export const scimListQuerySchema = z.object({
  filter: z.string().max(1024).optional(),
  startIndex: z.coerce.number().int().min(1).default(1),
  count: z.coerce.number().int().min(0).max(100).default(50),
  attributes: z.string().max(512).optional(),
  excludedAttributes: z.string().max(512).optional(),
});

export const scimAttributesQuerySchema = z.object({
  attributes: z.string().max(512).optional(),
  excludedAttributes: z.string().max(512).optional(),
});

export const scimUserBodySchema = z.object({
  schemas: z.array(z.string()).optional(),
  userName: z.string().min(3).max(320),
  externalId: z.string().max(256).nullable().optional(),
  displayName: z.string().max(200).nullable().optional(),
  name: z
    .object({
      givenName: z.string().max(100).nullable().optional(),
      familyName: z.string().max(100).nullable().optional(),
      formatted: z.string().max(200).nullable().optional(),
    })
    .optional(),
  emails: z
    .array(
      z.object({
        value: z.email(),
        type: z.string().optional(),
        primary: z.boolean().optional(),
      }),
    )
    .optional(),
  active: z.boolean().optional(),
  title: z.string().max(200).nullable().optional(),
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User': z
    .object({
      employeeNumber: z.string().max(128).nullable().optional(),
      organization: z.string().max(200).nullable().optional(),
      department: z.string().max(200).nullable().optional(),
      title: z.string().max(200).nullable().optional(),
    })
    .optional(),
});

export const scimGroupBodySchema = z.object({
  schemas: z.array(z.string()).optional(),
  displayName: z.string().min(1).max(200),
  externalId: z.string().max(256).nullable().optional(),
  members: z
    .array(
      z.object({
        value: uuidSchema,
        display: z.string().optional(),
      }),
    )
    .optional(),
});

export const scimPatchBodySchema = z.object({
  schemas: z.array(z.string()).min(1),
  Operations: z
    .array(
      z.object({
        op: z.enum([
          'add',
          'remove',
          'replace',
          'Add',
          'Remove',
          'Replace',
          'ADD',
          'REMOVE',
          'REPLACE',
        ]),
        path: z.string().max(512).optional(),
        value: z.unknown().optional(),
      }),
    )
    .min(1),
});
