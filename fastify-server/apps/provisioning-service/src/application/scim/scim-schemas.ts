import type { ScimGroup } from '../../domain/entities/scim-group.entity.js';
import type { ScimUserRecord } from '../../domain/repositories/provisioning.repository.js';

export const SCIM_SCHEMAS = {
  USER: 'urn:ietf:params:scim:schemas:core:2.0:User',
  ENTERPRISE_USER: 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User',
  GROUP: 'urn:ietf:params:scim:schemas:core:2.0:Group',
  LIST_RESPONSE: 'urn:ietf:params:scim:api:messages:2.0:ListResponse',
  PATCH_OP: 'urn:ietf:params:scim:api:messages:2.0:PatchOp',
  ERROR: 'urn:ietf:params:scim:api:messages:2.0:Error',
  SERVICE_PROVIDER_CONFIG: 'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig',
  RESOURCE_TYPE: 'urn:ietf:params:scim:schemas:core:2.0:ResourceType',
  SCHEMA: 'urn:ietf:params:scim:schemas:core:2.0:Schema',
} as const;

export function getServiceProviderConfig(baseUrl: string) {
  return {
    schemas: [SCIM_SCHEMAS.SERVICE_PROVIDER_CONFIG],
    documentationUri: `${baseUrl}/docs`,
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 100 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [
      {
        type: 'oauthbearertoken',
        name: 'OAuth Bearer Token',
        description: 'Tenant-scoped SCIM 2.0 Bearer Token',
        primary: true,
      },
    ],
    meta: {
      location: `${baseUrl}/scim/v2/ServiceProviderConfig`,
      resourceType: 'ServiceProviderConfig',
    },
  };
}

export function getResourceTypes(baseUrl: string) {
  return [
    {
      schemas: [SCIM_SCHEMAS.RESOURCE_TYPE],
      id: 'User',
      name: 'User',
      endpoint: '/Users',
      description: 'Enterprise User Account',
      schema: SCIM_SCHEMAS.USER,
      schemaExtensions: [{ schema: SCIM_SCHEMAS.ENTERPRISE_USER, required: false }],
      meta: {
        location: `${baseUrl}/scim/v2/ResourceTypes/User`,
        resourceType: 'ResourceType',
      },
    },
    {
      schemas: [SCIM_SCHEMAS.RESOURCE_TYPE],
      id: 'Group',
      name: 'Group',
      endpoint: '/Groups',
      description: 'Enterprise Group',
      schema: SCIM_SCHEMAS.GROUP,
      meta: {
        location: `${baseUrl}/scim/v2/ResourceTypes/Group`,
        resourceType: 'ResourceType',
      },
    },
  ];
}

export function getScimSchemas(baseUrl: string) {
  return [
    {
      schemas: [SCIM_SCHEMAS.SCHEMA],
      id: SCIM_SCHEMAS.USER,
      name: 'User',
      description: 'User Account',
      attributes: [
        { name: 'userName', type: 'string', required: true, uniqueness: 'server' },
        { name: 'externalId', type: 'string', required: false, mutability: 'readWrite' },
        {
          name: 'name',
          type: 'complex',
          subAttributes: [
            { name: 'givenName', type: 'string' },
            { name: 'familyName', type: 'string' },
            { name: 'formatted', type: 'string' },
          ],
        },
        { name: 'displayName', type: 'string', required: false },
        { name: 'active', type: 'boolean', required: false },
        {
          name: 'emails',
          type: 'complex',
          multiValued: true,
          subAttributes: [
            { name: 'value', type: 'string' },
            { name: 'type', type: 'string' },
            { name: 'primary', type: 'boolean' },
          ],
        },
        { name: 'groups', type: 'complex', multiValued: true, mutability: 'readOnly' },
      ],
      meta: {
        location: `${baseUrl}/scim/v2/Schemas/${SCIM_SCHEMAS.USER}`,
        resourceType: 'Schema',
      },
    },
    {
      schemas: [SCIM_SCHEMAS.SCHEMA],
      id: SCIM_SCHEMAS.ENTERPRISE_USER,
      name: 'EnterpriseUser',
      description: 'Enterprise User Extension',
      attributes: [
        { name: 'employeeNumber', type: 'string' },
        { name: 'organization', type: 'string' },
        { name: 'department', type: 'string' },
        { name: 'title', type: 'string' },
      ],
      meta: {
        location: `${baseUrl}/scim/v2/Schemas/${SCIM_SCHEMAS.ENTERPRISE_USER}`,
        resourceType: 'Schema',
      },
    },
    {
      schemas: [SCIM_SCHEMAS.SCHEMA],
      id: SCIM_SCHEMAS.GROUP,
      name: 'Group',
      description: 'Group',
      attributes: [
        { name: 'displayName', type: 'string', required: true, uniqueness: 'server' },
        { name: 'externalId', type: 'string', required: false },
        {
          name: 'members',
          type: 'complex',
          multiValued: true,
          subAttributes: [
            { name: 'value', type: 'string' },
            { name: 'display', type: 'string' },
            { name: '$ref', type: 'reference' },
          ],
        },
      ],
      meta: {
        location: `${baseUrl}/scim/v2/Schemas/${SCIM_SCHEMAS.GROUP}`,
        resourceType: 'Schema',
      },
    },
  ];
}

export function toScimUserResource(
  user: ScimUserRecord,
  groups: ReadonlyArray<{ id: string; displayName: string }>,
  scimBaseUrl: string,
) {
  const hasEnterprise = Boolean(
    user.employeeId || user.organization || user.department || user.jobTitle,
  );
  const schemas: string[] = [SCIM_SCHEMAS.USER];
  if (hasEnterprise) schemas.push(SCIM_SCHEMAS.ENTERPRISE_USER);

  return {
    schemas,
    id: user.id,
    ...(user.externalId ? { externalId: user.externalId } : {}),
    userName: user.email,
    name: {
      ...(user.givenName ? { givenName: user.givenName } : {}),
      ...(user.familyName ? { familyName: user.familyName } : {}),
      ...(user.displayName ? { formatted: user.displayName } : {}),
    },
    ...(user.displayName ? { displayName: user.displayName } : {}),
    active: user.status === 'ACTIVE',
    emails: [{ value: user.email, type: 'work', primary: true }],
    ...(user.jobTitle ? { title: user.jobTitle } : {}),
    groups: groups.map((g) => ({
      value: g.id,
      display: g.displayName,
      $ref: `${scimBaseUrl}/Groups/${g.id}`,
    })),
    ...(hasEnterprise
      ? {
          [SCIM_SCHEMAS.ENTERPRISE_USER]: {
            ...(user.employeeId ? { employeeNumber: user.employeeId } : {}),
            ...(user.organization ? { organization: user.organization } : {}),
            ...(user.department ? { department: user.department } : {}),
            ...(user.jobTitle ? { title: user.jobTitle } : {}),
          },
        }
      : {}),
    meta: {
      resourceType: 'User',
      created: user.createdAt.toISOString(),
      lastModified: user.updatedAt.toISOString(),
      location: `${scimBaseUrl}/Users/${user.id}`,
    },
  };
}

export function toScimGroupResource(
  group: ScimGroup,
  members: ReadonlyArray<{ id: string; displayName: string | null; email: string }>,
  scimBaseUrl: string,
) {
  return {
    schemas: [SCIM_SCHEMAS.GROUP],
    id: group.id,
    ...(group.externalId ? { externalId: group.externalId } : {}),
    displayName: group.displayName,
    members: members.map((m) => ({
      value: m.id,
      display: m.displayName ?? m.email,
      $ref: `${scimBaseUrl}/Users/${m.id}`,
    })),
    meta: {
      resourceType: 'Group',
      created: group.createdAt.toISOString(),
      lastModified: group.updatedAt.toISOString(),
      location: `${scimBaseUrl}/Groups/${group.id}`,
    },
  };
}

export function projectScimAttributes(
  resource: Record<string, unknown>,
  attributesParam?: string,
  excludedAttributesParam?: string,
): Record<string, unknown> {
  if (!attributesParam && !excludedAttributesParam) return resource;

  if (attributesParam) {
    const requested = new Set(
      attributesParam
        .split(',')
        .map((a) => a.trim().toLowerCase())
        .filter(Boolean),
    );
    const out: Record<string, unknown> = {
      schemas: resource['schemas'],
      id: resource['id'],
      meta: resource['meta'],
    };
    for (const [k, v] of Object.entries(resource)) {
      if (requested.has(k.toLowerCase())) {
        out[k] = v;
      }
    }
    return out;
  }

  const excluded = new Set(
    (excludedAttributesParam ?? '')
      .split(',')
      .map((a) => a.trim().toLowerCase())
      .filter(Boolean),
  );
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(resource)) {
    if (k === 'schemas' || k === 'id' || k === 'meta' || !excluded.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return out;
}
