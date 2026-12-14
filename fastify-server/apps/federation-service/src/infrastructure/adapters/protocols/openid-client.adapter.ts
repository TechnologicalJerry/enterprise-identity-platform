import { assertSafeExternalUrl } from '@eip/security';
import { ExternalDependencyError, UnauthorizedError } from '@eip/shared-kernel';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import * as oidcClient from 'openid-client';
import type {
  OidcBackchannelLogoutPayload,
  OidcDiscoveryResult,
  OidcProtocolPort,
  OidcTokenExchangeResult,
} from '../../../application/interfaces/oidc-protocol.port.js';
import type { OidcProviderConfig } from '../../../domain/entities/identity-provider.entity.js';

export class OpenIdClientProtocolAdapter implements OidcProtocolPort {
  public constructor(
    private readonly allowPrivateIdpUrls: boolean,
    private readonly timeoutMs: number,
  ) {}

  private async buildConfiguration(
    config: OidcProviderConfig,
    clientSecret?: string,
  ): Promise<oidcClient.Configuration> {
    const clientAuth = clientSecret ? oidcClient.ClientSecretPost(clientSecret) : oidcClient.None();

    const discoveryOptions: oidcClient.DiscoveryRequestOptions = {
      timeout: this.timeoutMs / 1000,
    };

    if (config.discoveryUrl) {
      const safeUrl = await assertSafeExternalUrl(config.discoveryUrl, {
        allowPrivateUrls: this.allowPrivateIdpUrls,
      });
      return oidcClient.discovery(
        safeUrl,
        config.clientId,
        clientSecret ? { client_secret: clientSecret } : undefined,
        clientAuth,
        discoveryOptions,
      );
    }

    if (!config.authorizationEndpoint || !config.tokenEndpoint) {
      throw new ExternalDependencyError(
        'OIDC',
        'Provider requires discoveryUrl or authorizationEndpoint + tokenEndpoint',
      );
    }

    await assertSafeExternalUrl(config.authorizationEndpoint, {
      allowPrivateUrls: this.allowPrivateIdpUrls,
    });
    await assertSafeExternalUrl(config.tokenEndpoint, {
      allowPrivateUrls: this.allowPrivateIdpUrls,
    });
    if (config.jwksUri) {
      await assertSafeExternalUrl(config.jwksUri, {
        allowPrivateUrls: this.allowPrivateIdpUrls,
      });
    }

    const serverMetadata: oidcClient.ServerMetadata = {
      issuer: config.authorizationEndpoint,
      authorization_endpoint: config.authorizationEndpoint,
      token_endpoint: config.tokenEndpoint,
      ...(config.jwksUri ? { jwks_uri: config.jwksUri } : {}),
      ...(config.userinfoEndpoint ? { userinfo_endpoint: config.userinfoEndpoint } : {}),
      ...(config.endSessionEndpoint ? { end_session_endpoint: config.endSessionEndpoint } : {}),
    };

    return new oidcClient.Configuration(
      serverMetadata,
      config.clientId,
      clientSecret ? { client_secret: clientSecret } : undefined,
      clientAuth,
    );
  }

  public async discover(config: OidcProviderConfig): Promise<OidcDiscoveryResult> {
    try {
      const cfg = await this.buildConfiguration(config);
      const meta = cfg.serverMetadata();
      return {
        issuer: meta.issuer,
        authorizationEndpoint: meta.authorization_endpoint ?? '',
        tokenEndpoint: meta.token_endpoint ?? '',
        jwksUri: meta.jwks_uri,
        userinfoEndpoint: meta.userinfo_endpoint,
        endSessionEndpoint: meta.end_session_endpoint,
      };
    } catch (err) {
      if (err instanceof ExternalDependencyError) throw err;
      throw new ExternalDependencyError(
        'OIDC',
        err instanceof Error ? err.message : 'Discovery failed',
        err,
      );
    }
  }

  public async buildAuthorizationUrl(params: {
    config: OidcProviderConfig;
    clientSecret?: string | undefined;
    redirectUri: string;
    state: string;
    nonce: string;
    codeChallenge: string;
    loginHint?: string | undefined;
  }): Promise<string> {
    const cfg = await this.buildConfiguration(params.config, params.clientSecret);
    const url = oidcClient.buildAuthorizationUrl(cfg, {
      redirect_uri: params.redirectUri,
      scope: params.config.scopes.join(' '),
      state: params.state,
      nonce: params.nonce,
      code_challenge: params.codeChallenge,
      code_challenge_method: 'S256',
      ...(params.loginHint ? { login_hint: params.loginHint } : {}),
    });
    return url.toString();
  }

  public async exchangeCodeAndValidate(params: {
    config: OidcProviderConfig;
    clientSecret?: string | undefined;
    callbackUrl: string;
    expectedState: string;
    expectedNonce: string;
    codeVerifier: string;
  }): Promise<OidcTokenExchangeResult> {
    const cfg = await this.buildConfiguration(params.config, params.clientSecret);
    try {
      const tokens = await oidcClient.authorizationCodeGrant(cfg, new URL(params.callbackUrl), {
        expectedState: params.expectedState,
        expectedNonce: params.expectedNonce,
        pkceCodeVerifier: params.codeVerifier,
      });

      const idClaims = tokens.claims();
      if (!idClaims || typeof idClaims.sub !== 'string') {
        throw new UnauthorizedError('OIDC ID token missing subject claim');
      }

      let userinfoClaims: Record<string, unknown> = {};
      if (cfg.serverMetadata().userinfo_endpoint && tokens.access_token) {
        try {
          const userInfo = await oidcClient.fetchUserInfo(cfg, tokens.access_token, idClaims.sub);
          userinfoClaims = userInfo;
        } catch {
          // UserInfo is optional when ID token already contains required claims
        }
      }

      return {
        subject: idClaims.sub,
        idTokenClaims: idClaims as unknown as Record<string, unknown>,
        userinfoClaims,
        idTokenHint: tokens.id_token,
      };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError(
        err instanceof Error
          ? `OIDC callback validation failed: ${err.message}`
          : 'OIDC validation failed',
      );
    }
  }

  public async buildEndSessionUrl(params: {
    config: OidcProviderConfig;
    postLogoutRedirectUri?: string | undefined;
    idTokenHint?: string | undefined;
    state?: string | undefined;
  }): Promise<string | null> {
    const cfg = await this.buildConfiguration(params.config);
    if (!cfg.serverMetadata().end_session_endpoint) {
      return null;
    }
    const url = oidcClient.buildEndSessionUrl(cfg, {
      ...(params.postLogoutRedirectUri
        ? { post_logout_redirect_uri: params.postLogoutRedirectUri }
        : {}),
      ...(params.idTokenHint ? { id_token_hint: params.idTokenHint } : {}),
      ...(params.state ? { state: params.state } : {}),
    });
    return url.toString();
  }

  public async verifyBackchannelLogoutToken(params: {
    config: OidcProviderConfig;
    expectedIssuer: string;
    logoutToken: string;
  }): Promise<OidcBackchannelLogoutPayload> {
    const cfg = await this.buildConfiguration(params.config);
    const jwksUri = cfg.serverMetadata().jwks_uri;
    if (!jwksUri) {
      throw new UnauthorizedError('OIDC provider has no jwks_uri for back-channel logout');
    }

    const safeJwks = await assertSafeExternalUrl(jwksUri, {
      allowPrivateUrls: this.allowPrivateIdpUrls,
    });
    const jwks = createRemoteJWKSet(safeJwks);

    try {
      const { payload } = await jwtVerify(params.logoutToken, jwks, {
        issuer: cfg.serverMetadata().issuer || params.expectedIssuer,
        audience: params.config.clientId,
      });

      if (payload['nonce'] !== undefined) {
        throw new UnauthorizedError('OIDC logout_token must not contain a nonce claim');
      }

      const events = payload['events'] as Record<string, unknown> | undefined;
      if (!events || !events['http://schemas.openid.net/event/backchannel-logout']) {
        throw new UnauthorizedError('OIDC logout_token missing backchannel-logout event claim');
      }

      return {
        issuer: payload.iss ?? params.expectedIssuer,
        subject: typeof payload.sub === 'string' ? payload.sub : undefined,
        sid: typeof payload['sid'] === 'string' ? payload['sid'] : undefined,
      };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError('Invalid OIDC back-channel logout_token');
    }
  }
}
