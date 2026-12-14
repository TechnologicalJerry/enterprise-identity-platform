import { apiSuccessSchema, uuidSchema } from '@eip/validation';
import { z } from 'zod';
import {
  PROVIDER_PROTOCOLS,
  PROVIDER_TYPES,
} from '../../domain/entities/identity-provider.entity.js';

export const tenantProviderParamsSchema = z.object({
  tenantId: uuidSchema,
  providerId: uuidSchema,
});

export const tenantIdOnlySchema = z.object({
  tenantId: uuidSchema,
});

export const providerIdOnlySchema = z.object({
  providerId: uuidSchema,
});

const claimMappingSchema = z.object({
  emailAttribute: z.string().min(1).optional(),
  displayNameAttribute: z.string().min(1).optional(),
  givenNameAttribute: z.string().min(1).optional(),
  familyNameAttribute: z.string().min(1).optional(),
  groupsAttribute: z.string().min(1).optional(),
});

export const oidcConfigSchema = z.object({
  discoveryUrl: z.url().optional(),
  authorizationEndpoint: z.url().optional(),
  tokenEndpoint: z.url().optional(),
  jwksUri: z.url().optional(),
  userinfoEndpoint: z.url().optional(),
  endSessionEndpoint: z.url().optional(),
  clientId: z.string().min(1),
  redirectUris: z.array(z.url()).min(1),
  scopes: z.array(z.string().min(1)).default(['openid', 'profile', 'email']),
  entraTenantId: z.string().min(1).optional(),
  oktaDomain: z.string().min(1).optional(),
  oktaAuthServerId: z.string().min(1).optional(),
  requireMfaFromProvider: z.boolean().default(false),
  claimMapping: claimMappingSchema.optional(),
});

export const samlConfigSchema = z.object({
  idpEntityId: z.string().min(1).optional(),
  idpSsoUrl: z.url(),
  idpSloUrl: z.url().optional(),
  idpMetadataUrl: z.url().optional(),
  idpCertificates: z.array(z.string().min(32)).min(1),
  spEntityId: z.string().min(1),
  acsUrl: z.url(),
  sloUrl: z.url().optional(),
  wantAssertionsSigned: z.boolean().default(true),
  wantAuthnResponseSigned: z.boolean().default(true),
  signAuthnRequest: z.boolean().default(false),
  allowIdpInitiated: z.boolean().default(false),
  nameIdFormat: z.string().default('urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'),
  signatureAlgorithm: z.enum(['sha256', 'sha512']).default('sha256'),
  requireMfaFromProvider: z.boolean().default(false),
  claimMapping: claimMappingSchema.optional(),
});

const providerSecretsSchema = z.object({
  clientSecret: z.string().min(1).optional(),
  samlPrivateKeyPem: z.string().min(32).optional(),
  samlSigningCertPem: z.string().min(32).optional(),
});

export const createIdentityProviderBodySchema = z.object({
  name: z.string().min(2).max(200),
  providerType: z.enum(PROVIDER_TYPES),
  protocol: z.enum(PROVIDER_PROTOCOLS),
  enabled: z.boolean().default(true),
  isDefault: z.boolean().default(false),
  issuer: z.string().min(1).nullable().optional(),
  config: z.union([oidcConfigSchema, samlConfigSchema]),
  domainIds: z.array(uuidSchema).optional(),
  secrets: providerSecretsSchema.optional(),
});

export const updateIdentityProviderBodySchema = z.object({
  name: z.string().min(2).max(200).optional(),
  enabled: z.boolean().optional(),
  isDefault: z.boolean().optional(),
  issuer: z.string().min(1).nullable().optional(),
  config: z.union([oidcConfigSchema, samlConfigSchema]).optional(),
  domainIds: z.array(uuidSchema).optional(),
  secrets: providerSecretsSchema.optional(),
});

export const identityProviderDtoSchema = z.object({
  id: uuidSchema,
  tenantId: uuidSchema,
  name: z.string(),
  providerType: z.enum(PROVIDER_TYPES),
  protocol: z.enum(PROVIDER_PROTOCOLS),
  enabled: z.boolean(),
  isDefault: z.boolean(),
  issuer: z.string().nullable(),
  config: z.record(z.string(), z.unknown()),
  domainIds: z.array(uuidSchema),
  hasStoredSecrets: z.boolean(),
  lastValidatedAt: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export const emailFirstDiscoverBodySchema = z.object({
  email: z.email(),
});

export const initiateSsoBodySchema = z
  .object({
    email: z.email().optional(),
    providerId: uuidSchema.optional(),
    redirectAfterLogin: z.url().optional(),
  })
  .refine((data) => Boolean(data.email) || Boolean(data.providerId), {
    error: 'Either email or providerId must be provided',
  });

export const oidcCallbackQuerySchema = z.object({
  code: z.string().min(1).optional(),
  state: z.string().min(1),
  error: z.string().optional(),
  error_description: z.string().optional(),
});

export const samlAcsBodySchema = z.object({
  SAMLResponse: z.string().min(1),
  RelayState: z.string().optional(),
});

export const oidcBackchannelBodySchema = z.object({
  logout_token: z.string().min(1),
});

export const oidcLogoutQuerySchema = z.object({
  post_logout_redirect_uri: z.url().optional(),
  id_token_hint: z.string().optional(),
  state: z.string().optional(),
});

export const providerResponseSchema = apiSuccessSchema(identityProviderDtoSchema);
export const providerListResponseSchema = apiSuccessSchema(z.array(identityProviderDtoSchema));
export const providerDeleteResponseSchema = apiSuccessSchema(z.object({ deleted: z.boolean() }));
export const providerTestResponseSchema = apiSuccessSchema(
  z.object({
    reachable: z.boolean(),
    protocol: z.enum(PROVIDER_PROTOCOLS),
    issuer: z.string().nullable(),
    details: z.record(z.string(), z.unknown()),
  }),
);
export const discoverResponseSchema = apiSuccessSchema(
  z.object({
    strategy: z.enum(['SSO', 'LOCAL', 'UNKNOWN']),
    domain: z.string().optional(),
    tenantId: uuidSchema.optional(),
    tenantSlug: z.string().optional(),
    enforceSso: z.boolean().optional(),
    allowLocalAuth: z.boolean().optional(),
    provider: z
      .object({
        id: uuidSchema,
        name: z.string(),
        providerType: z.string(),
        protocol: z.enum(PROVIDER_PROTOCOLS),
      })
      .optional(),
  }),
);
export const initiateSsoResponseSchema = apiSuccessSchema(
  z.object({
    authorizationUrl: z.string(),
    protocol: z.enum(PROVIDER_PROTOCOLS),
    providerId: uuidSchema,
    tenantId: uuidSchema,
    state: z.string().optional(),
  }),
);
