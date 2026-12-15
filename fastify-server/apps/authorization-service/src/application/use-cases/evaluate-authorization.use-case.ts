import type { EphemeralStorePort } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthorizationRepositoryPort } from '../../domain/repositories/authorization.repository.js';

export function authzCacheKey(tenantId: string, userId: string): string {
  return `authz:perms:${tenantId}:${userId}`;
}

export class EvaluateAuthorizationUseCase {
  public constructor(
    private readonly authzRepo: AuthorizationRepositoryPort,
    private readonly ephemeralStore: EphemeralStorePort,
    private readonly cacheTtlSeconds = 300,
  ) {}

  public async getEffectiveAccess(
    tenantId: string,
    userId: string,
    correlationId = 'authz-eval',
  ): Promise<{ roles: string[]; permissions: string[] }> {
    const key = authzCacheKey(tenantId, userId);
    const cached = await this.ephemeralStore.get(key);
    if (cached) {
      return JSON.parse(cached) as { roles: string[]; permissions: string[] };
    }

    const ctx = TrustedTenantContext.createTrusted({
      tenantId,
      source: 'auth_token',
      correlationId,
      actorId: userId,
    });
    const access = await this.authzRepo.getEffectiveAccess(ctx, userId);
    await this.ephemeralStore.set(key, JSON.stringify(access), this.cacheTtlSeconds);
    return access;
  }

  public async invalidateUserCache(tenantId: string, userId: string): Promise<void> {
    await this.ephemeralStore.delete(authzCacheKey(tenantId, userId));
  }
}
