import { constantTimeEquals } from '@eip/security';
import { ForbiddenError, TenantIsolationError, UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { FastifyRequest } from 'fastify';

export function extractBearerOrApiKey(request: FastifyRequest): string | undefined {
  const apiKeyHeader = request.headers['x-platform-api-key'];
  if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
    return apiKeyHeader.trim();
  }
  const authHeader = request.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice('Bearer '.length).trim();
    if (token.length > 0) return token;
  }
  return undefined;
}

export function createPlatformAdminPreHandler(expectedApiKey: string) {
  return async function verifyPlatformAdminKey(request: FastifyRequest): Promise<void> {
    const presented = extractBearerOrApiKey(request);
    if (!presented) {
      throw new UnauthorizedError('Platform administrator credential is required');
    }
    if (!constantTimeEquals(presented, expectedApiKey)) {
      throw new ForbiddenError('Invalid platform administrator credential');
    }
  };
}

export function buildTrustedTenantContextFromRequest(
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
    actorId: request.authPrincipal?.actorId ?? 'platform-admin',
  });
}
