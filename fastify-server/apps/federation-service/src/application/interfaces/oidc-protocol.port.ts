import type { OidcProviderConfig } from '../../domain/entities/identity-provider.entity.js';

export interface OidcDiscoveryResult {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri?: string | undefined;
  readonly userinfoEndpoint?: string | undefined;
  readonly endSessionEndpoint?: string | undefined;
}

export interface OidcTokenExchangeResult {
  readonly subject: string;
  readonly idTokenClaims: Record<string, unknown>;
  readonly userinfoClaims: Record<string, unknown>;
  readonly idTokenHint?: string | undefined;
}

export interface OidcBackchannelLogoutPayload {
  readonly issuer: string;
  readonly subject?: string | undefined;
  readonly sid?: string | undefined;
}

export interface OidcProtocolPort {
  discover(config: OidcProviderConfig): Promise<OidcDiscoveryResult>;
  buildAuthorizationUrl(params: {
    config: OidcProviderConfig;
    clientSecret?: string | undefined;
    redirectUri: string;
    state: string;
    nonce: string;
    codeChallenge: string;
    loginHint?: string | undefined;
  }): Promise<string>;
  exchangeCodeAndValidate(params: {
    config: OidcProviderConfig;
    clientSecret?: string | undefined;
    callbackUrl: string;
    expectedState: string;
    expectedNonce: string;
    codeVerifier: string;
  }): Promise<OidcTokenExchangeResult>;
  buildEndSessionUrl(params: {
    config: OidcProviderConfig;
    postLogoutRedirectUri?: string | undefined;
    idTokenHint?: string | undefined;
    state?: string | undefined;
  }): Promise<string | null>;
  verifyBackchannelLogoutToken(params: {
    config: OidcProviderConfig;
    expectedIssuer: string;
    logoutToken: string;
  }): Promise<OidcBackchannelLogoutPayload>;
}
