import { ForbiddenError, TenantIsolationError, UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext, type AuthenticatedUserContext } from '@eip/tenant-context';
import type { FastifyRequest } from 'fastify';
import type { ValidateSessionUseCase } from '../../application/use-cases/validate-session.use-case.js';
import { ACCESS_TOKEN_COOKIE } from '../cookies.js';

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: AuthenticatedUserContext | undefined;
  }
}

export function buildTrustedTenantContext(
  request: FastifyRequest,
  tenantId: string,
): TrustedTenantContext {
  const headerTenantId = request.headers['x-tenant-id'];
  if (typeof headerTenantId === 'string' && headerTenantId.trim().length > 0) {
    if (headerTenantId.trim().toLowerCase() !== tenantId.toLowerCase()) {
      throw new TenantIsolationError('Header x-tenant-id does not match requested tenant resource');
    }
  }
  return TrustedTenantContext.createTrusted({
    tenantId,
    source: request.authPrincipal?.kind === 'user_session' ? 'auth_token' : 'platform_admin',
    correlationId: request.correlationId,
    actorId: request.authPrincipal?.actorId ?? request.authUser?.userId ?? 'platform-admin',
  });
}

export function createRequireAuthPreHandler(
  validateSession: ValidateSessionUseCase,
  allowedOrigins: readonly string[],
) {
  const originSet = new Set(allowedOrigins.map((o) => o.toLowerCase()));

  return async function requireAuthenticatedSession(request: FastifyRequest): Promise<void> {
    const authHeader = request.headers.authorization;
    const bearerToken =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice('Bearer '.length).trim()
        : undefined;
    const cookieToken = request.cookies[ACCESS_TOKEN_COOKIE];
    const token = bearerToken ?? cookieToken;

    if (!token) {
      throw new UnauthorizedError('Authentication token is required');
    }

    // CSRF Origin check when cookie authentication is used on state-changing requests
    if (!bearerToken && cookieToken) {
      const method = request.method.toUpperCase();
      if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
        const origin = request.headers.origin;
        if (origin && originSet.size > 0 && !originSet.has(origin.toLowerCase())) {
          throw new ForbiddenError('CSRF origin check failed');
        }
      }
    }

    request.authUser = await validateSession.execute(token, request.correlationId);
  };
}
