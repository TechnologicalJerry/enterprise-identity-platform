import { DomainRuleError, Entity } from '@eip/shared-kernel';

export const AUTH_METHODS = ['LOCAL', 'OIDC', 'SAML'] as const;
export type AuthMethod = (typeof AUTH_METHODS)[number];

export interface TenantSettingsProps {
  tenantId: string;
  allowLocalAuth: boolean;
  enforceSso: boolean;
  requireMfa: boolean;
  allowedAuthMethods: AuthMethod[];
  sessionTtlSeconds: number;
  idleTimeoutSeconds: number;
  jitProvisioningEnabled: boolean;
  metadata: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
}

export class TenantSettings extends Entity<TenantSettingsProps> {
  private constructor(id: string, props: TenantSettingsProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get allowLocalAuth(): boolean {
    return this.props.allowLocalAuth;
  }
  public get enforceSso(): boolean {
    return this.props.enforceSso;
  }
  public get requireMfa(): boolean {
    return this.props.requireMfa;
  }
  public get allowedAuthMethods(): readonly AuthMethod[] {
    return this.props.allowedAuthMethods;
  }
  public get sessionTtlSeconds(): number {
    return this.props.sessionTtlSeconds;
  }
  public get idleTimeoutSeconds(): number {
    return this.props.idleTimeoutSeconds;
  }
  public get jitProvisioningEnabled(): boolean {
    return this.props.jitProvisioningEnabled;
  }
  public get metadata(): Record<string, unknown> {
    return this.props.metadata;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  private static validateInvariants(props: TenantSettingsProps): void {
    if (props.allowedAuthMethods.length === 0) {
      throw new DomainRuleError('At least one authentication method must be allowed');
    }
    if (props.enforceSso && props.allowLocalAuth) {
      throw new DomainRuleError('Cannot enforce SSO while allowLocalAuth is enabled');
    }
    if (
      props.enforceSso &&
      !props.allowedAuthMethods.includes('OIDC') &&
      !props.allowedAuthMethods.includes('SAML')
    ) {
      throw new DomainRuleError('Enforcing SSO requires OIDC or SAML in allowedAuthMethods');
    }
    if (props.sessionTtlSeconds < 300 || props.sessionTtlSeconds > 2_592_000) {
      throw new DomainRuleError('sessionTtlSeconds must be between 300 and 2592000');
    }
    if (props.idleTimeoutSeconds < 60 || props.idleTimeoutSeconds > props.sessionTtlSeconds) {
      throw new DomainRuleError('idleTimeoutSeconds must be between 60 and sessionTtlSeconds');
    }
  }

  public static createDefault(params: { id: string; tenantId: string }): TenantSettings {
    const now = new Date();
    const props: TenantSettingsProps = {
      tenantId: params.tenantId,
      allowLocalAuth: true,
      enforceSso: false,
      requireMfa: false,
      allowedAuthMethods: ['LOCAL', 'OIDC', 'SAML'],
      sessionTtlSeconds: 28_800,
      idleTimeoutSeconds: 1_800,
      jitProvisioningEnabled: false,
      metadata: {},
      createdAt: now,
      updatedAt: now,
    };
    TenantSettings.validateInvariants(props);
    return new TenantSettings(params.id, props);
  }

  public static rehydrate(id: string, props: TenantSettingsProps): TenantSettings {
    return new TenantSettings(id, props);
  }

  public update(patch: {
    allowLocalAuth?: boolean | undefined;
    enforceSso?: boolean | undefined;
    requireMfa?: boolean | undefined;
    allowedAuthMethods?: AuthMethod[] | undefined;
    sessionTtlSeconds?: number | undefined;
    idleTimeoutSeconds?: number | undefined;
    jitProvisioningEnabled?: boolean | undefined;
    metadata?: Record<string, unknown> | undefined;
  }): void {
    const next: TenantSettingsProps = {
      ...this.props,
      allowLocalAuth: patch.allowLocalAuth ?? this.props.allowLocalAuth,
      enforceSso: patch.enforceSso ?? this.props.enforceSso,
      requireMfa: patch.requireMfa ?? this.props.requireMfa,
      allowedAuthMethods: patch.allowedAuthMethods
        ? [...new Set(patch.allowedAuthMethods)]
        : this.props.allowedAuthMethods,
      sessionTtlSeconds: patch.sessionTtlSeconds ?? this.props.sessionTtlSeconds,
      idleTimeoutSeconds: patch.idleTimeoutSeconds ?? this.props.idleTimeoutSeconds,
      jitProvisioningEnabled: patch.jitProvisioningEnabled ?? this.props.jitProvisioningEnabled,
      metadata: patch.metadata ?? this.props.metadata,
      updatedAt: new Date(),
    };
    TenantSettings.validateInvariants(next);
    Object.assign(this.props, next);
  }
}
