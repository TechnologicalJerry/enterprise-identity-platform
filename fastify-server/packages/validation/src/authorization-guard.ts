import { timingSafeEqual } from 'node:crypto';
import { ForbiddenError, TenantIsolationError, UnauthorizedError } from '@eip/shared-kernel';
import type { FastifyRequest } from 'fastify';

export interface AuthPrincipal {
  readonly kind: 'platform_admin' | 'user_session';
  readonly actorId: string;
  readonly tenantId?: string | undefined;
  readonly sessionId?: string | undefined;
  readonly roles: ReadonlySet<string>;
  readonly permissions: ReadonlySet<string>;
  readonly isPlatformLevel: boolean;
}

export interface AuthorizationGuardResolver {
  authenticateToken(
    rawToken: string,
    correlationId: string,
  ): Promise<{
    userId: string;
    tenantId: string;
    sessionId: string;
  }>;
  resolveEffectiveAccess(
    tenantId: string,
    userId: string,
  ): Promise<{
    roles: readonly string[];
    permissions: readonly string[];
  }>;
  recordDeniedDecision(input: {
    tenantId?: string | undefined;
    userId?: string | undefined;
    required: string;
    correlationId: string;
    path: string;
    method: string;
    reason: string;
  }): Promise<void>;
}

declare module 'fastify' {
  interface FastifyRequest {
    authPrincipal?: AuthPrincipal | undefined;
  }
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export interface AuthorizationGuards {
  requirePermission(permission: string): (request: FastifyRequest) => Promise<void>;
  requireAnyPermission(permissions: readonly string[]): (request: FastifyRequest) => Promise<void>;
  requireAllPermissions(permissions: readonly string[]): (request: FastifyRequest) => Promise<void>;
  requireRole(roleSlug: string): (request: FastifyRequest) => Promise<void>;
}

export function createAuthorizationGuards(options: {
  readonly platformAdminApiKey: string;
  readonly resolver?: AuthorizationGuardResolver | undefined;
}): AuthorizationGuards {
  async function resolvePrincipal(request: FastifyRequest): Promise<AuthPrincipal> {
    if (request.authPrincipal) {
      return request.authPrincipal;
    }

    const apiKeyHeader = request.headers['x-platform-api-key'];
    const authHeader = request.headers.authorization;
    const bearer =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice('Bearer '.length).trim()
        : undefined;

    if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
      if (!safeEqual(apiKeyHeader.trim(), options.platformAdminApiKey)) {
        throw new ForbiddenError('Invalid platform administrator credential');
      }
      const principal: AuthPrincipal = {
        kind: 'platform_admin',
        actorId: 'platform-admin',
        roles: new Set(['platform-super-admin']),
        permissions: new Set(['*']),
        isPlatformLevel: true,
      };
      request.authPrincipal = principal;
      return principal;
    }

    // Support platform API key via Bearer only if it matches the platform key
    if (bearer && safeEqual(bearer, options.platformAdminApiKey)) {
      const principal: AuthPrincipal = {
        kind: 'platform_admin',
        actorId: 'platform-admin',
        roles: new Set(['platform-super-admin']),
        permissions: new Set(['*']),
        isPlatformLevel: true,
      };
      request.authPrincipal = principal;
      return principal;
    }

    const cookieMap = (request as unknown as { cookies?: Record<string, string | undefined> })
      .cookies;
    const cookieToken = cookieMap?.['eip_access_token'];
    const token = bearer ?? cookieToken;

    if (!token) {
      throw new UnauthorizedError('Authentication credential is required');
    }

    if (!options.resolver) {
      throw new ForbiddenError('Invalid authentication credential');
    }

    const sessionUser = await options.resolver.authenticateToken(token, request.correlationId);
    const access = await options.resolver.resolveEffectiveAccess(
      sessionUser.tenantId,
      sessionUser.userId,
    );
    const roleSet = new Set(access.roles);
    const permSet = new Set(access.permissions);
    const isPlatformLevel = roleSet.has('platform-super-admin') || roleSet.has('platform-admin');

    const principal: AuthPrincipal = {
      kind: 'user_session',
      actorId: sessionUser.userId,
      tenantId: sessionUser.tenantId,
      sessionId: sessionUser.sessionId,
      roles: roleSet,
      permissions: permSet,
      isPlatformLevel,
    };
    request.authPrincipal = principal;
    return principal;
  }

  async function enforceTenantScope(
    request: FastifyRequest,
    principal: AuthPrincipal,
    requiredLabel: string,
  ): Promise<void> {
    const params = request.params as Record<string, unknown> | undefined;
    const paramTenantId = typeof params?.['tenantId'] === 'string' ? params['tenantId'] : undefined;
    const headerTenantIdRaw = request.headers['x-tenant-id'];
    const headerTenantId =
      typeof headerTenantIdRaw === 'string' && headerTenantIdRaw.trim().length > 0
        ? headerTenantIdRaw.trim()
        : undefined;

    if (paramTenantId && headerTenantId) {
      if (paramTenantId.toLowerCase() !== headerTenantId.toLowerCase()) {
        throw new TenantIsolationError(
          'Header x-tenant-id does not match requested tenant resource',
        );
      }
    }

    const targetTenantId = paramTenantId ?? headerTenantId;
    if (
      targetTenantId &&
      principal.kind === 'user_session' &&
      !principal.isPlatformLevel &&
      principal.tenantId?.toLowerCase() !== targetTenantId.toLowerCase()
    ) {
      if (options.resolver) {
        await options.resolver.recordDeniedDecision({
          tenantId: principal.tenantId,
          userId: principal.actorId,
          required: requiredLabel,
          correlationId: request.correlationId,
          path: request.url,
          method: request.method,
          reason: 'cross_tenant_access_denied',
        });
      }
      throw new TenantIsolationError('Cross-tenant access is denied');
    }
  }

  function hasPermission(principal: AuthPrincipal, permission: string): boolean {
    return principal.permissions.has('*') || principal.permissions.has(permission);
  }

  async function denyWithAudit(
    request: FastifyRequest,
    principal: AuthPrincipal,
    required: string,
    message: string,
  ): Promise<never> {
    if (options.resolver) {
      await options.resolver.recordDeniedDecision({
        tenantId: principal.tenantId,
        userId: principal.kind === 'user_session' ? principal.actorId : undefined,
        required,
        correlationId: request.correlationId,
        path: request.url,
        method: request.method,
        reason: 'missing_required_authorization',
      });
    }
    throw new ForbiddenError(message);
  }

  return {
    requirePermission(permission: string) {
      return async (request: FastifyRequest): Promise<void> => {
        const principal = await resolvePrincipal(request);
        await enforceTenantScope(request, principal, permission);
        if (!hasPermission(principal, permission)) {
          await denyWithAudit(
            request,
            principal,
            permission,
            `Missing required permission '${permission}'`,
          );
        }
      };
    },

    requireAnyPermission(permissions: readonly string[]) {
      return async (request: FastifyRequest): Promise<void> => {
        const principal = await resolvePrincipal(request);
        await enforceTenantScope(request, principal, permissions.join('|'));
        if (!permissions.some((p) => hasPermission(principal, p))) {
          await denyWithAudit(
            request,
            principal,
            permissions.join('|'),
            `Requires one of permissions: ${permissions.join(', ')}`,
          );
        }
      };
    },

    requireAllPermissions(permissions: readonly string[]) {
      return async (request: FastifyRequest): Promise<void> => {
        const principal = await resolvePrincipal(request);
        await enforceTenantScope(request, principal, permissions.join('&'));
        if (!permissions.every((p) => hasPermission(principal, p))) {
          await denyWithAudit(
            request,
            principal,
            permissions.join('&'),
            `Requires all permissions: ${permissions.join(', ')}`,
          );
        }
      };
    },

    requireRole(roleSlug: string) {
      return async (request: FastifyRequest): Promise<void> => {
        const principal = await resolvePrincipal(request);
        await enforceTenantScope(request, principal, `role:${roleSlug}`);
        if (!principal.roles.has('platform-super-admin') && !principal.roles.has(roleSlug)) {
          await denyWithAudit(
            request,
            principal,
            `role:${roleSlug}`,
            `Requires role '${roleSlug}'`,
          );
        }
      };
    },
  };
}
