import { TenantIsolationError } from '@eip/shared-kernel';

export type TenantContextSource = 'platform_admin' | 'verified_domain' | 'auth_token';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class TrustedTenantContext {
  public readonly tenantId: string;
  public readonly source: TenantContextSource;
  public readonly correlationId: string;
  public readonly actorId?: string | undefined;

  private constructor(params: {
    tenantId: string;
    source: TenantContextSource;
    correlationId: string;
    actorId?: string | undefined;
  }) {
    this.tenantId = params.tenantId;
    this.source = params.source;
    this.correlationId = params.correlationId;
    this.actorId = params.actorId;
    Object.freeze(this);
  }

  public static createTrusted(params: {
    tenantId: string;
    source: TenantContextSource;
    correlationId: string;
    actorId?: string | undefined;
  }): TrustedTenantContext {
    if (!UUID_REGEX.test(params.tenantId)) {
      throw new TenantIsolationError('Invalid tenant identifier format');
    }
    return new TrustedTenantContext(params);
  }

  public assertMatchesTenant(targetTenantId: string): void {
    if (this.tenantId.toLowerCase() !== targetTenantId.toLowerCase()) {
      throw new TenantIsolationError(
        'Tenant context mismatch: access across tenant boundaries is denied',
      );
    }
  }
}
