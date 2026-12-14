import { InMemoryEphemeralStore, type SecretsManagerPort } from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { describe, expect, it } from 'vitest';
import {
  IdentityProvider,
  type ProviderType,
} from '../../domain/entities/identity-provider.entity.js';
import type {
  IdentityProviderRepositoryPort,
  ResolvedTenantProviderContext,
} from '../../domain/repositories/identity-provider.repository.js';
import { AdfsAdapter } from '../../infrastructure/adapters/providers/adfs.adapter.js';
import { EntraIdAdapter } from '../../infrastructure/adapters/providers/entra-id.adapter.js';
import { OktaAdapter } from '../../infrastructure/adapters/providers/okta.adapter.js';
import type { OidcProtocolPort } from '../interfaces/oidc-protocol.port.js';
import type { IdentityProviderAdapter } from '../interfaces/provider-adapter.port.js';
import type { SamlProtocolPort } from '../interfaces/saml-protocol.port.js';
import { EmailFirstDiscoverUseCase } from '../use-cases/email-first-discover.use-case.js';
import { HandleOidcCallbackUseCase } from '../use-cases/handle-oidc-callback.use-case.js';
import { HandleSamlAcsUseCase } from '../use-cases/handle-saml-acs.use-case.js';
import { InitiateSsoUseCase } from '../use-cases/initiate-sso.use-case.js';

describe('Federation Adapters, Email-First SSO, OIDC Replay & SAML ACS', () => {
  it('normalizes Entra ID & Okta discovery URLs and extracts ADFS/Entra MFA + group claims', () => {
    const entra = new EntraIdAdapter();
    const entraNorm = entra.normalizeConfiguration('OIDC', {
      entraTenantId: 'contoso-tenant-id',
      clientId: 'client-1',
      redirectUris: ['https://auth.example.com/api/v1/sso/oidc/1/callback'],
      scopes: [],
      requireMfaFromProvider: true,
    });
    expect((entraNorm.config as { discoveryUrl: string }).discoveryUrl).toBe(
      'https://login.microsoftonline.com/contoso-tenant-id/v2.0/.well-known/openid-configuration',
    );

    const okta = new OktaAdapter();
    const oktaNorm = okta.normalizeConfiguration('OIDC', {
      oktaDomain: 'acme.okta.com',
      clientId: 'okta-client',
      redirectUris: ['https://auth.example.com/api/v1/sso/oidc/2/callback'],
      scopes: [],
      requireMfaFromProvider: false,
    });
    expect((oktaNorm.config as { discoveryUrl: string }).discoveryUrl).toBe(
      'https://acme.okta.com/oauth2/default/.well-known/openid-configuration',
    );

    const adfs = new AdfsAdapter();
    const claims = adfs.extractNormalizedClaims({
      nameID: 'alice@corp.local',
      'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': 'Alice@Corp.Local',
      'http://schemas.xmlsoap.org/claims/Group': ['IAM-Admins', 'Engineering'],
      'http://schemas.microsoft.com/claims/authnmethodsreferences': [
        'http://schemas.microsoft.com/claims/multipleauthn',
      ],
    });
    expect(claims.email).toBe('alice@corp.local');
    expect(claims.groups).toEqual(['IAM-Admins', 'Engineering']);
    expect(claims.mfaVerified).toBe(true);
  });

  it('prevents OIDC state replay and IdP-initiated SAML when disabled', async () => {
    const tenantId = '11111111-1111-4111-8111-111111111111';
    const oidcProvider = IdentityProvider.create({
      id: '22222222-2222-4222-8222-222222222222',
      tenantId,
      name: 'Entra OIDC',
      providerType: 'ENTRA_ID',
      protocol: 'OIDC',
      enabled: true,
      isDefault: true,
      config: {
        discoveryUrl:
          'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration',
        clientId: 'client-1',
        redirectUris: [
          'https://auth.example.com/api/v1/sso/oidc/22222222-2222-4222-8222-222222222222/callback',
        ],
        scopes: ['openid', 'profile', 'email'],
        requireMfaFromProvider: false,
      },
    });

    const samlProvider = IdentityProvider.create({
      id: '33333333-3333-4333-8333-333333333333',
      tenantId,
      name: 'ADFS SAML',
      providerType: 'ADFS',
      protocol: 'SAML',
      enabled: true,
      isDefault: false,
      config: {
        idpSsoUrl: 'https://adfs.example.com/adfs/ls/',
        idpCertificates: ['MIICertPlaceholderDataForUnitTestingOnly1234567890'],
        spEntityId: 'https://auth.example.com/saml/sp',
        acsUrl: 'https://auth.example.com/api/v1/sso/saml/33333333-3333-4333-8333-333333333333/acs',
        wantAssertionsSigned: true,
        wantAuthnResponseSigned: true,
        signAuthnRequest: false,
        allowIdpInitiated: false,
        nameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        signatureAlgorithm: 'sha256',
        requireMfaFromProvider: false,
      },
    });

    const providers = new Map([
      [oidcProvider.id, oidcProvider],
      [samlProvider.id, samlProvider],
    ]);

    const repo: IdentityProviderRepositoryPort = {
      async create() {},
      async findById(_ctx: TrustedTenantContext, id: string) {
        return providers.get(id) ?? null;
      },
      async findByIdPlatform(id: string) {
        return providers.get(id) ?? null;
      },
      async listByTenant() {
        return [...providers.values()];
      },
      async update() {},
      async delete() {
        return true;
      },
      async clearDefaultProvider() {},
      async listDomainIdsByProvider() {
        return [];
      },
      async verifyDomainsBelongToTenant() {
        return true;
      },
      async resolveEnabledProviderForDomain(
        domain: string,
      ): Promise<ResolvedTenantProviderContext | null> {
        if (domain !== 'contoso.com') return null;
        return {
          tenantId,
          tenantSlug: 'contoso',
          tenantStatus: 'ACTIVE',
          allowLocalAuth: false,
          enforceSso: true,
          requireMfa: false,
          allowedAuthMethods: ['OIDC', 'SAML'],
          provider: oidcProvider,
        };
      },
    };

    const store = new InMemoryEphemeralStore();
    const secrets: SecretsManagerPort = {
      async readSecret() {
        return { clientSecret: 'secret-val' };
      },
      async writeSecret() {},
      async deleteSecret() {},
      async healthCheck() {
        return { enabled: true, healthy: true };
      },
    };

    const oidcProtocol: OidcProtocolPort = {
      async discover() {
        return {
          issuer: 'https://login.microsoftonline.com/t/v2.0',
          authorizationEndpoint: 'https://login.microsoftonline.com/t/oauth2/v2.0/authorize',
          tokenEndpoint: 'https://login.microsoftonline.com/t/oauth2/v2.0/token',
        };
      },
      async buildAuthorizationUrl(p) {
        return `https://login.microsoftonline.com/authorize?state=${p.state}&code_challenge=${p.codeChallenge}`;
      },
      async exchangeCodeAndValidate() {
        return {
          subject: 'entra-sub-1',
          idTokenClaims: { email: 'alice@contoso.com', email_verified: true, amr: ['mfa'] },
          userinfoClaims: {},
        };
      },
      async buildEndSessionUrl() {
        return null;
      },
      async verifyBackchannelLogoutToken() {
        return { issuer: 'https://login.microsoftonline.com/t/v2.0', subject: 'entra-sub-1' };
      },
    };

    const samlProtocol: SamlProtocolPort = {
      async generateSpMetadata() {
        return '<EntityDescriptor />';
      },
      async createAuthnRequestUrl(p) {
        return `https://adfs.example.com/adfs/ls/?RelayState=${p.relayState}`;
      },
      async validatePostResponse() {
        return { nameId: 'alice@contoso.com', attributes: { email: 'alice@contoso.com' } };
      },
      async createLogoutRequestUrl() {
        return null;
      },
      async validateLogoutRequestOrResponse() {
        return { loggedOut: true };
      },
      async fetchAndParseIdpMetadata() {
        return { entityId: 'idp', ssoUrl: 'https://adfs.example.com/adfs/ls/', certificates: [] };
      },
    };

    const adapters = new Map<ProviderType, IdentityProviderAdapter>([
      ['ENTRA_ID', new EntraIdAdapter()],
      ['ADFS', new AdfsAdapter()],
    ]);

    const auditWriter = { async record() {} };
    const loginBridge = {
      async completeFederatedLogin(p: { email: string; providerId: string }) {
        return {
          accessToken: 'jwt-token',
          refreshToken: 'refresh-token',
          tokenType: 'Bearer' as const,
          expiresInSeconds: 900,
          sessionId: '44444444-4444-4444-8444-444444444444',
          user: {
            id: '55555555-5555-4555-8555-555555555555',
            tenantId,
            email: p.email,
            displayName: 'Alice',
            status: 'ACTIVE',
          },
        };
      },
      async revokeSessionsByProviderSubject() {
        return 1;
      },
    };

    const discover = new EmailFirstDiscoverUseCase(repo);
    const discovered = await discover.execute('alice@contoso.com');
    expect(discovered?.strategy).toBe('SSO');
    expect(discovered?.provider?.id).toBe(oidcProvider.id);
    expect(await discover.execute('alice@unknown-domain.example')).toBeNull();

    const initiate = new InitiateSsoUseCase(
      repo,
      secrets,
      oidcProtocol,
      samlProtocol,
      store,
      auditWriter,
      'https://auth.example.com',
      '/api/v1',
      600,
    );
    const oidcInit = await initiate.execute({
      email: 'alice@contoso.com',
      correlationId: 'corr-1',
    });
    expect(oidcInit.protocol).toBe('OIDC');
    expect(oidcInit.state).toBeTruthy();

    const oidcCallback = new HandleOidcCallbackUseCase(
      repo,
      secrets,
      oidcProtocol,
      adapters,
      store,
      loginBridge,
      auditWriter,
    );

    const callbackSuccess = await oidcCallback.execute({
      providerId: oidcProvider.id,
      state: oidcInit.state ?? '',
      fullCallbackUrl: `https://auth.example.com/api/v1/sso/oidc/${oidcProvider.id}/callback?code=abc&state=${oidcInit.state}`,
      correlationId: 'corr-2',
    });
    expect(callbackSuccess.authResult.user.email).toBe('alice@contoso.com');

    // Replaying the same OIDC state must fail
    await expect(
      oidcCallback.execute({
        providerId: oidcProvider.id,
        state: oidcInit.state ?? '',
        fullCallbackUrl: `https://auth.example.com/api/v1/sso/oidc/${oidcProvider.id}/callback?code=abc&state=${oidcInit.state}`,
        correlationId: 'corr-3',
      }),
    ).rejects.toThrow(/Invalid, expired, or already-used/);

    // SAML IdP-initiated must fail when allowIdpInitiated is false
    const samlAcs = new HandleSamlAcsUseCase(
      repo,
      secrets,
      samlProtocol,
      adapters,
      store,
      loginBridge,
      auditWriter,
    );
    await expect(
      samlAcs.execute({
        providerId: samlProvider.id,
        samlResponse: 'base64-response',
        correlationId: 'corr-4',
      }),
    ).rejects.toThrow(/IdP-initiated SAML SSO is disabled/);
  });
});
