import { jsonSchemaTransform } from '@eip/validation';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import type { FastifyInstance } from 'fastify';

export async function registerSwaggerPlugins(fastify: FastifyInstance): Promise<void> {
  await fastify.register(swagger, {
    openapi: {
      openapi: '3.1.0',
      info: {
        title: 'Enterprise Identity Platform API',
        description:
          'Multi-tenant Enterprise Identity and Access Management (IAM) & SCIM 2.0 API Gateway',
        version: '0.3.0',
      },
      tags: [
        { name: 'System', description: 'Liveness and infrastructure readiness probes' },
        { name: 'Tenants', description: 'Multi-tenant organization lifecycle and settings' },
        { name: 'Domains', description: 'Domain registration, DNS TXT verification, and lookup' },
        {
          name: 'Users',
          description: 'Tenant-scoped user lifecycle and external identity linking',
        },
        {
          name: 'Authentication',
          description: 'Local Argon2id login, session cookies, refresh rotation, and logout',
        },
        {
          name: 'Identity Providers',
          description:
            'Tenant OIDC/SAML IdP configuration (Entra ID, Okta, ADFS) & OpenBao secrets',
        },
        {
          name: 'SSO',
          description: 'Email-first discovery, OIDC PKCE & SAML 2.0 SP SSO/SLO flows',
        },
        {
          name: 'Authorization',
          description: 'RBAC roles, granular permissions, and user role assignments',
        },
        {
          name: 'Mappings',
          description: 'External group-to-role and identity attribute mapping rules',
        },
        {
          name: 'SCIM Administration',
          description: 'SCIM bearer token management and provisioning history',
        },
        {
          name: 'SCIM 2.0',
          description: 'RFC 7643/7644 SCIM 2.0 Users, Groups, and Discovery endpoints',
        },
        {
          name: 'Audit',
          description: 'Tenant-scoped authentication and authorization audit events',
        },
      ],
      components: {
        securitySchemes: {
          platformApiKey: {
            type: 'apiKey',
            in: 'header',
            name: 'x-platform-api-key',
            description: 'Platform administrator control-plane credential',
          },
          bearerAuth: {
            type: 'http',
            scheme: 'bearer',
            bearerFormat: 'JWT',
            description: 'Access token JWT (also accepted via eip_access_token HTTP-only cookie)',
          },
          scimBearerAuth: {
            type: 'http',
            scheme: 'bearer',
            description: 'Tenant-scoped SCIM 2.0 provisioning bearer token',
          },
        },
      },
    },
    transform: jsonSchemaTransform,
  });

  await fastify.register(swaggerUi, {
    routePrefix: '/docs',
    uiConfig: {
      docExpansion: 'list',
      deepLinking: true,
    },
  });
}
