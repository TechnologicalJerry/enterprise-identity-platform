export interface TenantPolicySnapshot {
  readonly tenantId: string;
  readonly slug: string;
  readonly status: 'PROVISIONING' | 'ACTIVE' | 'SUSPENDED' | 'DELETED';
  readonly allowLocalAuth: boolean;
  readonly enforceSso: boolean;
  readonly requireMfa: boolean;
  readonly allowedAuthMethods: readonly ('LOCAL' | 'OIDC' | 'SAML')[];
  readonly sessionTtlSeconds: number;
  readonly idleTimeoutSeconds: number;
  readonly jitProvisioningEnabled: boolean;
}

export interface TenantPolicyReaderPort {
  getTenantPolicy(tenantId: string): Promise<TenantPolicySnapshot | null>;
  getTenantPolicyBySlug(slug: string): Promise<TenantPolicySnapshot | null>;
}
