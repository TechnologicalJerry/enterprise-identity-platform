import { AggregateRoot, DomainRuleError } from '@eip/shared-kernel';

export const PROVIDER_TYPES = ['ENTRA_ID', 'OKTA', 'ADFS', 'GENERIC_OIDC', 'GENERIC_SAML'] as const;
export type ProviderType = (typeof PROVIDER_TYPES)[number];

export const PROVIDER_PROTOCOLS = ['OIDC', 'SAML'] as const;
export type ProviderProtocol = (typeof PROVIDER_PROTOCOLS)[number];

export interface ClaimMappingConfig {
  readonly emailAttribute?: string | undefined;
  readonly displayNameAttribute?: string | undefined;
  readonly givenNameAttribute?: string | undefined;
  readonly familyNameAttribute?: string | undefined;
  readonly groupsAttribute?: string | undefined;
}

export interface OidcProviderConfig {
  readonly discoveryUrl?: string | undefined;
  readonly authorizationEndpoint?: string | undefined;
  readonly tokenEndpoint?: string | undefined;
  readonly jwksUri?: string | undefined;
  readonly userinfoEndpoint?: string | undefined;
  readonly endSessionEndpoint?: string | undefined;
  readonly clientId: string;
  readonly redirectUris: string[];
  readonly scopes: string[];
  readonly entraTenantId?: string | undefined;
  readonly oktaDomain?: string | undefined;
  readonly oktaAuthServerId?: string | undefined;
  readonly requireMfaFromProvider: boolean;
  readonly claimMapping?: ClaimMappingConfig | undefined;
}

export interface SamlProviderConfig {
  readonly idpEntityId?: string | undefined;
  readonly idpSsoUrl: string;
  readonly idpSloUrl?: string | undefined;
  readonly idpMetadataUrl?: string | undefined;
  readonly idpCertificates: string[];
  readonly spEntityId: string;
  readonly acsUrl: string;
  readonly sloUrl?: string | undefined;
  readonly wantAssertionsSigned: boolean;
  readonly wantAuthnResponseSigned: boolean;
  readonly signAuthnRequest: boolean;
  readonly allowIdpInitiated: boolean;
  readonly nameIdFormat: string;
  readonly signatureAlgorithm: 'sha256' | 'sha512';
  readonly requireMfaFromProvider: boolean;
  readonly claimMapping?: ClaimMappingConfig | undefined;
}

export type IdentityProviderConfig = OidcProviderConfig | SamlProviderConfig;

export interface IdentityProviderProps {
  tenantId: string;
  name: string;
  providerType: ProviderType;
  protocol: ProviderProtocol;
  enabled: boolean;
  isDefault: boolean;
  issuer: string | null;
  config: IdentityProviderConfig;
  secretRef: string | null;
  lastValidatedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class IdentityProvider extends AggregateRoot<IdentityProviderProps> {
  private constructor(id: string, props: IdentityProviderProps) {
    super(id, props);
  }

  public get tenantId(): string {
    return this.props.tenantId;
  }
  public get name(): string {
    return this.props.name;
  }
  public get providerType(): ProviderType {
    return this.props.providerType;
  }
  public get protocol(): ProviderProtocol {
    return this.props.protocol;
  }
  public get enabled(): boolean {
    return this.props.enabled;
  }
  public get isDefault(): boolean {
    return this.props.isDefault;
  }
  public get issuer(): string | null {
    return this.props.issuer;
  }
  public get config(): IdentityProviderConfig {
    return this.props.config;
  }
  public get secretRef(): string | null {
    return this.props.secretRef;
  }
  public get lastValidatedAt(): Date | null {
    return this.props.lastValidatedAt;
  }
  public get createdAt(): Date {
    return this.props.createdAt;
  }
  public get updatedAt(): Date {
    return this.props.updatedAt;
  }

  private static validateProtocolAndType(
    providerType: ProviderType,
    protocol: ProviderProtocol,
  ): void {
    if (providerType === 'GENERIC_OIDC' && protocol !== 'OIDC') {
      throw new DomainRuleError('GENERIC_OIDC provider must use OIDC protocol');
    }
    if ((providerType === 'GENERIC_SAML' || providerType === 'ADFS') && protocol !== 'SAML') {
      throw new DomainRuleError(`${providerType} provider must use SAML protocol`);
    }
  }

  private static validateConfig(protocol: ProviderProtocol, config: IdentityProviderConfig): void {
    if (protocol === 'OIDC') {
      const oidc = config as OidcProviderConfig;
      if (!oidc.clientId || oidc.clientId.trim().length === 0) {
        throw new DomainRuleError('OIDC provider requires clientId');
      }
      if (oidc.redirectUris.length === 0) {
        throw new DomainRuleError('OIDC provider requires at least one redirectUri');
      }
      for (const uri of oidc.redirectUris) {
        if (uri.includes('*') || uri.includes('#')) {
          throw new DomainRuleError(
            `Invalid OIDC redirectUri '${uri}': wildcards/fragments forbidden`,
          );
        }
        try {
          new URL(uri);
        } catch {
          throw new DomainRuleError(`Invalid OIDC redirectUri '${uri}'`);
        }
      }
      if (!oidc.discoveryUrl && (!oidc.authorizationEndpoint || !oidc.tokenEndpoint)) {
        throw new DomainRuleError(
          'OIDC provider requires discoveryUrl or explicit authorizationEndpoint and tokenEndpoint',
        );
      }
    } else {
      const saml = config as SamlProviderConfig;
      if (!saml.idpSsoUrl || !saml.spEntityId || !saml.acsUrl) {
        throw new DomainRuleError('SAML provider requires idpSsoUrl, spEntityId, and acsUrl');
      }
      if (saml.idpCertificates.length === 0) {
        throw new DomainRuleError('SAML provider requires at least one X.509 IdP certificate');
      }
      if (!saml.wantAssertionsSigned && !saml.wantAuthnResponseSigned) {
        throw new DomainRuleError(
          'SAML security policy requires wantAssertionsSigned or wantAuthnResponseSigned',
        );
      }
    }
  }

  public static create(params: {
    id: string;
    tenantId: string;
    name: string;
    providerType: ProviderType;
    protocol: ProviderProtocol;
    enabled?: boolean | undefined;
    isDefault?: boolean | undefined;
    issuer?: string | null | undefined;
    config: IdentityProviderConfig;
    secretRef?: string | null | undefined;
  }): IdentityProvider {
    IdentityProvider.validateProtocolAndType(params.providerType, params.protocol);
    IdentityProvider.validateConfig(params.protocol, params.config);

    const now = new Date();
    return new IdentityProvider(params.id, {
      tenantId: params.tenantId,
      name: params.name.trim(),
      providerType: params.providerType,
      protocol: params.protocol,
      enabled: params.enabled ?? true,
      isDefault: params.isDefault ?? false,
      issuer: params.issuer ?? null,
      config: params.config,
      secretRef: params.secretRef ?? null,
      lastValidatedAt: null,
      createdAt: now,
      updatedAt: now,
    });
  }

  public static rehydrate(id: string, props: IdentityProviderProps): IdentityProvider {
    return new IdentityProvider(id, props);
  }

  public update(patch: {
    name?: string | undefined;
    enabled?: boolean | undefined;
    isDefault?: boolean | undefined;
    issuer?: string | null | undefined;
    config?: IdentityProviderConfig | undefined;
    secretRef?: string | null | undefined;
  }): void {
    const nextConfig = patch.config ?? this.props.config;
    IdentityProvider.validateConfig(this.props.protocol, nextConfig);

    if (patch.name !== undefined) this.props.name = patch.name.trim();
    if (patch.enabled !== undefined) this.props.enabled = patch.enabled;
    if (patch.isDefault !== undefined) this.props.isDefault = patch.isDefault;
    if (patch.issuer !== undefined) this.props.issuer = patch.issuer;
    if (patch.config !== undefined) this.props.config = patch.config;
    if (patch.secretRef !== undefined) this.props.secretRef = patch.secretRef;
    this.props.updatedAt = new Date();
  }

  public markValidated(now: Date = new Date()): void {
    this.props.lastValidatedAt = now;
    this.props.updatedAt = now;
  }
}
