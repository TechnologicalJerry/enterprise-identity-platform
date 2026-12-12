import { apiSuccessSchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';
import { DOMAIN_VERIFICATION_STATUSES } from '../../domain/value-objects/domain-verification-status.vo.js';

export const tenantDomainParamsSchema = z.object({
  tenantId: uuidSchema,
  domainId: uuidSchema,
});

export const registerDomainBodySchema = z.object({
  domainName: z.string().min(3).max(253),
});

export const verifyDomainBodySchema = z.object({
  setAsPrimary: z.boolean().optional(),
});

export const resolveDomainQuerySchema = z
  .object({
    domain: z.string().min(3).max(253).optional(),
    email: z.email().optional(),
  })
  .refine((val) => Boolean(val.domain) || Boolean(val.email), {
    error: 'Either domain or email query parameter is required',
  });

export const tenantDomainDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  domainName: z.string(),
  isPrimary: z.boolean(),
  status: z.enum(DOMAIN_VERIFICATION_STATUSES),
  verificationMethod: z.literal('DNS_TXT'),
  verificationRecordName: z.string(),
  expectedTxtValue: z.string(),
  verificationAttempts: z.number().int(),
  lastCheckedAt: z.string().nullable(),
  verifiedAt: z.string().nullable(),
  expiresAt: z.string(),
  nextRevalidationAt: z.string().nullable(),
  failureReason: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const verifiedDomainResolutionDtoSchema = z.object({
  tenantId: uuidSchema,
  tenantSlug: z.string(),
  tenantName: z.string(),
  organizationName: z.string(),
  domainId: uuidSchema,
  domainName: z.string(),
  verifiedAt: z.string().nullable(),
});

export const domainResponseSchema = apiSuccessSchema(tenantDomainDtoSchema);
export const domainListResponseSchema = apiSuccessSchema(z.array(tenantDomainDtoSchema));
export const domainDeleteResponseSchema = apiSuccessSchema(z.object({ deleted: z.boolean() }));
export const domainResolutionResponseSchema = apiSuccessSchema(verifiedDomainResolutionDtoSchema);
