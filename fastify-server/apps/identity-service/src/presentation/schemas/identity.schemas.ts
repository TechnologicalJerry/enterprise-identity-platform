import { apiSuccessSchema, paginationQuerySchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';
import { USER_STATUSES } from '../../domain/entities/user.entity.js';

export const tenantUserParamsSchema = z.object({
  tenantId: uuidSchema,
  userId: uuidSchema,
});

export const tenantOnlyParamSchema = z.object({
  tenantId: uuidSchema,
});

export const sessionOnlyParamSchema = z.object({
  sessionId: uuidSchema,
});

export const createUserBodySchema = z.object({
  email: z.email(),
  password: z.string().min(8).max(128).optional(),
  displayName: z.string().min(1).max(200).nullable().optional(),
  givenName: z.string().min(1).max(100).nullable().optional(),
  familyName: z.string().min(1).max(100).nullable().optional(),
  emailVerified: z.boolean().optional(),
  status: z.enum(USER_STATUSES).optional(),
  profile: z.record(z.string(), z.unknown()).optional(),
});

export const updateUserBodySchema = z.object({
  displayName: z.string().min(1).max(200).nullable().optional(),
  givenName: z.string().min(1).max(100).nullable().optional(),
  familyName: z.string().min(1).max(100).nullable().optional(),
  emailVerified: z.boolean().optional(),
  password: z.string().min(8).max(128).optional(),
  profile: z.record(z.string(), z.unknown()).optional(),
});

export const transitionUserStatusBodySchema = z.object({
  status: z.enum(USER_STATUSES),
  reason: z.string().max(500).optional(),
});

export const linkExternalIdentityBodySchema = z.object({
  providerId: uuidSchema,
  providerSubject: z.string().min(1).max(512),
  email: z.email().nullable().optional(),
  attributes: z.record(z.string(), z.unknown()).optional(),
});

export const listUsersQuerySchema = paginationQuerySchema.extend({
  status: z.enum(USER_STATUSES).optional(),
});

export const listAuditQuerySchema = paginationQuerySchema.extend({
  eventType: z.string().min(1).max(64).optional(),
});

export const localLoginBodySchema = z
  .object({
    tenantId: uuidSchema.optional(),
    tenantSlug: z.string().min(3).max(63).optional(),
    email: z.email(),
    password: z.string().min(1).max(128),
  })
  .refine((data) => Boolean(data.tenantId) || Boolean(data.tenantSlug), {
    error: 'Either tenantId or tenantSlug must be provided',
  });

export const refreshTokenBodySchema = z.object({
  refreshToken: z.string().min(16).optional(),
});

export const userDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  email: z.string(),
  emailVerified: z.boolean(),
  displayName: z.string().nullable(),
  givenName: z.string().nullable(),
  familyName: z.string().nullable(),
  status: z.enum(USER_STATUSES),
  hasPassword: z.boolean(),
  passwordUpdatedAt: z.string().nullable(),
  lastLoginAt: z.string().nullable(),
  profile: z.record(z.string(), z.unknown()),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const externalIdentityDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  userId: uuidSchema,
  providerId: uuidSchema,
  providerSubject: z.string(),
  email: z.string().nullable(),
  attributes: z.record(z.string(), z.unknown()),
  lastAuthenticatedAt: z.string().nullable(),
  createdAt: z.string(),
});

export const sessionSummaryDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  userId: uuidSchema,
  authMethod: z.enum(['LOCAL', 'OIDC', 'SAML']),
  providerId: uuidSchema.nullable(),
  mfaVerified: z.boolean(),
  ipAddress: z.string().nullable(),
  userAgent: z.string().nullable(),
  expiresAt: z.string(),
  idleExpiresAt: z.string(),
  lastActivityAt: z.string(),
  revokedAt: z.string().nullable(),
  revokedReason: z.string().nullable(),
  createdAt: z.string(),
});

export const authTokenResultDtoSchema = z.object({
  accessToken: z.string(),
  refreshToken: z.string(),
  tokenType: z.literal('Bearer'),
  expiresInSeconds: z.number().int(),
  sessionId: uuidSchema,
  user: userDtoSchema,
});

export const authAuditEventDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema.nullable(),
  actorUserId: uuidSchema.nullable(),
  eventType: z.string(),
  outcome: z.enum(['SUCCESS', 'FAILURE']),
  correlationId: z.string().nullable(),
  ipAddress: z.string().nullable(),
  userAgent: z.string().nullable(),
  details: z.record(z.string(), z.unknown()),
  occurredAt: z.string(),
});

export const userResponseSchema = apiSuccessSchema(userDtoSchema);
export const userWithIdentitiesResponseSchema = apiSuccessSchema(
  z.object({
    user: userDtoSchema,
    externalIdentities: z.array(externalIdentityDtoSchema),
  }),
);
export const userListResponseSchema = apiSuccessSchema(z.array(userDtoSchema));
export const externalIdentityResponseSchema = apiSuccessSchema(externalIdentityDtoSchema);
export const authTokenResponseSchema = apiSuccessSchema(authTokenResultDtoSchema);
export const sessionListResponseSchema = apiSuccessSchema(z.array(sessionSummaryDtoSchema));
export const logoutResponseSchema = apiSuccessSchema(z.object({ loggedOut: z.boolean() }));
export const sessionRevokeResponseSchema = apiSuccessSchema(z.object({ revoked: z.boolean() }));
export const currentAuthUserResponseSchema = apiSuccessSchema(
  z.object({
    userId: uuidSchema,
    tenantId: uuidSchema,
    sessionId: uuidSchema,
    authMethod: z.enum(['LOCAL', 'OIDC', 'SAML']),
    mfaVerified: z.boolean(),
    user: userDtoSchema,
  }),
);
export const auditEventListResponseSchema = apiSuccessSchema(z.array(authAuditEventDtoSchema));
