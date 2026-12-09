import { z } from 'zod';

export const uuidSchema = z.uuid();

export const paginationQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
});

export const paginationMetaSchema = z.object({
  page: z.number().int(),
  pageSize: z.number().int(),
  totalItems: z.number().int(),
  totalPages: z.number().int(),
});

export const apiMetaSchema = z.object({
  requestId: z.string(),
  correlationId: z.string(),
  timestamp: z.string(),
  pagination: paginationMetaSchema.optional(),
});

export const apiErrorResponseSchema = z.object({
  success: z.literal(false),
  error: z.object({
    code: z.string(),
    message: z.string(),
    details: z.unknown().optional(),
  }),
  meta: apiMetaSchema,
});

export function apiSuccessSchema<TData extends z.ZodType>(dataSchema: TData) {
  return z.object({
    success: z.literal(true),
    data: dataSchema,
    meta: apiMetaSchema,
  });
}

export type PaginationQuery = z.infer<typeof paginationQuerySchema>;
