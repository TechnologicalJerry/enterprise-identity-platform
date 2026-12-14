import type { SamlProviderConfig } from '../../domain/entities/identity-provider.entity.js';

export interface SamlValidationResult {
  readonly nameId: string;
  readonly sessionIndex?: string | undefined;
  readonly attributes: Record<string, unknown>;
  readonly inResponseTo?: string | undefined;
}

export interface ParsedSamlIdpMetadata {
  readonly entityId: string;
  readonly ssoUrl: string;
  readonly sloUrl?: string | undefined;
  readonly certificates: string[];
}

export interface SamlProtocolPort {
  generateSpMetadata(params: {
    config: SamlProviderConfig;
    spSigningCertPem?: string | undefined;
    spDecryptionCertPem?: string | undefined;
  }): Promise<string>;

  createAuthnRequestUrl(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    spSigningCertPem?: string | undefined;
    relayState: string;
    forceAuthn?: boolean | undefined;
  }): Promise<string>;

  validatePostResponse(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    samlResponse: string;
    allowIdpInitiated: boolean;
  }): Promise<SamlValidationResult>;

  createLogoutRequestUrl(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    nameId: string;
    sessionIndex?: string | undefined;
    relayState?: string | undefined;
  }): Promise<string | null>;

  validateLogoutRequestOrResponse(params: {
    config: SamlProviderConfig;
    originalQuery?: string | undefined;
    body?: Record<string, string> | undefined;
  }): Promise<{ loggedOut: boolean; nameId?: string | undefined; relayState?: string | undefined }>;

  fetchAndParseIdpMetadata(metadataUrl: string): Promise<ParsedSamlIdpMetadata>;
}
