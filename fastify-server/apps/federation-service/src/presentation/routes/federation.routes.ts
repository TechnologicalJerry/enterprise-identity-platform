import {
  apiErrorResponseSchema,
  type AuthorizationGuards,
  type ZodTypeProvider,
} from '@eip/validation';
import type { FastifyInstance } from 'fastify';
import type { FederationController } from '../controllers/federation.controller.js';
import {
  createIdentityProviderBodySchema,
  discoverResponseSchema,
  emailFirstDiscoverBodySchema,
  initiateSsoBodySchema,
  initiateSsoResponseSchema,
  oidcBackchannelBodySchema,
  oidcCallbackQuerySchema,
  oidcLogoutQuerySchema,
  providerDeleteResponseSchema,
  providerIdOnlySchema,
  providerListResponseSchema,
  providerResponseSchema,
  providerTestResponseSchema,
  samlAcsBodySchema,
  tenantIdOnlySchema,
  tenantProviderParamsSchema,
  updateIdentityProviderBodySchema,
} from '../schemas/federation.schemas.js';

export function registerFederationRoutes(
  fastify: FastifyInstance,
  controller: FederationController,
  deps: {
    guards: AuthorizationGuards;
    authRateLimitMax: number;
    authRateLimitWindowMs: number;
  },
): void {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  // Tenant Identity Provider Administration
  app.post('/tenants/:tenantId/identity-providers', {
    preHandler: [deps.guards.requirePermission('identity.providers.create')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'Create a tenant identity provider (OIDC or SAML) with secrets stored in OpenBao',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdOnlySchema,
      body: createIdentityProviderBodySchema,
      response: {
        201: providerResponseSchema,
        400: apiErrorResponseSchema,
        409: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.createProvider(req, reply, req.params.tenantId, req.body),
  });

  app.get('/tenants/:tenantId/identity-providers', {
    preHandler: [deps.guards.requirePermission('identity.providers.read')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'List configured identity providers for a tenant',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantIdOnlySchema,
      response: { 200: providerListResponseSchema },
    },
    handler: (req, reply) => controller.listProviders(req, reply, req.params.tenantId),
  });

  app.get('/tenants/:tenantId/identity-providers/:providerId', {
    preHandler: [deps.guards.requirePermission('identity.providers.read')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'Get an identity provider configuration (secrets redacted)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantProviderParamsSchema,
      response: {
        200: providerResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.getProvider(req, reply, req.params),
  });

  app.patch('/tenants/:tenantId/identity-providers/:providerId', {
    preHandler: [deps.guards.requirePermission('identity.providers.update')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'Update identity provider settings, domain bindings, or rotate secrets in OpenBao',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantProviderParamsSchema,
      body: updateIdentityProviderBodySchema,
      response: {
        200: providerResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.updateProvider(req, reply, req.params, req.body),
  });

  app.delete('/tenants/:tenantId/identity-providers/:providerId', {
    preHandler: [deps.guards.requirePermission('identity.providers.delete')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'Delete an identity provider and remove its OpenBao secret',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantProviderParamsSchema,
      response: {
        200: providerDeleteResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.deleteProvider(req, reply, req.params),
  });

  app.post('/tenants/:tenantId/identity-providers/:providerId/test', {
    preHandler: [deps.guards.requirePermission('identity.providers.update')],
    schema: {
      tags: ['Identity Providers'],
      summary: 'Test OIDC discovery or SAML metadata connectivity (SSRF-guarded)',
      security: [{ platformApiKey: [] }, { bearerAuth: [] }],
      params: tenantProviderParamsSchema,
      response: {
        200: providerTestResponseSchema,
        404: apiErrorResponseSchema,
        502: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.testProvider(req, reply, req.params),
  });

  // Email-First SSO & Federation Flows
  app.post('/auth/sso/discover', {
    config: {
      rateLimit: {
        max: deps.authRateLimitMax,
        timeWindow: deps.authRateLimitWindowMs,
      },
    },
    schema: {
      tags: ['SSO'],
      summary: 'Email-first authentication discovery (enumeration-safe)',
      body: emailFirstDiscoverBodySchema,
      response: {
        200: discoverResponseSchema,
      },
    },
    handler: (req, reply) => controller.discoverEmailFirst(req, reply, req.body),
  });

  app.post('/auth/sso/initiate', {
    config: {
      rateLimit: {
        max: deps.authRateLimitMax,
        timeWindow: deps.authRateLimitWindowMs,
      },
    },
    schema: {
      tags: ['SSO'],
      summary: 'Initiate SP-initiated OIDC (PKCE S256) or SAML 2.0 authentication',
      body: initiateSsoBodySchema,
      response: {
        200: initiateSsoResponseSchema,
        403: apiErrorResponseSchema,
        404: apiErrorResponseSchema,
      },
    },
    handler: (req, reply) => controller.initiateSso(req, reply, req.body),
  });

  app.get('/sso/oidc/:providerId/callback', {
    schema: {
      tags: ['SSO'],
      summary: 'OIDC Authorization Code callback endpoint',
      params: providerIdOnlySchema,
      querystring: oidcCallbackQuerySchema,
    },
    handler: (req, reply) =>
      controller.handleOidcCallback(req, reply, req.params.providerId, req.query),
  });

  app.get('/sso/oidc/:providerId/logout', {
    schema: {
      tags: ['SSO'],
      summary: 'Build OIDC RP-initiated end-session logout URL',
      params: providerIdOnlySchema,
      querystring: oidcLogoutQuerySchema,
    },
    handler: (req, reply) =>
      controller.handleOidcLogout(req, reply, req.params.providerId, req.query),
  });

  app.post('/sso/oidc/:providerId/backchannel-logout', {
    schema: {
      tags: ['SSO'],
      summary: 'OIDC Back-Channel Logout endpoint',
      params: providerIdOnlySchema,
      body: oidcBackchannelBodySchema,
    },
    handler: (req, reply) =>
      controller.handleOidcBackchannelLogout(req, reply, req.params.providerId, req.body),
  });

  app.get('/sso/saml/:providerId/metadata', {
    schema: {
      tags: ['SSO'],
      summary: 'SAML 2.0 Service Provider metadata XML',
      params: providerIdOnlySchema,
    },
    handler: (req, reply) => controller.getSamlMetadata(req, reply, req.params.providerId),
  });

  app.post('/sso/saml/:providerId/acs', {
    schema: {
      tags: ['SSO'],
      summary: 'SAML 2.0 Assertion Consumer Service (HTTP-POST binding)',
      params: providerIdOnlySchema,
      body: samlAcsBodySchema,
    },
    handler: (req, reply) => controller.handleSamlAcs(req, reply, req.params.providerId, req.body),
  });

  app.get('/sso/saml/:providerId/slo', {
    schema: {
      tags: ['SSO'],
      summary: 'SAML 2.0 Single Logout (HTTP-Redirect binding)',
      params: providerIdOnlySchema,
    },
    handler: (req, reply) => controller.handleSamlSlo(req, reply, req.params.providerId),
  });

  app.post('/sso/saml/:providerId/slo', {
    schema: {
      tags: ['SSO'],
      summary: 'SAML 2.0 Single Logout (HTTP-POST binding)',
      params: providerIdOnlySchema,
    },
    handler: (req, reply) => controller.handleSamlSlo(req, reply, req.params.providerId),
  });
}
