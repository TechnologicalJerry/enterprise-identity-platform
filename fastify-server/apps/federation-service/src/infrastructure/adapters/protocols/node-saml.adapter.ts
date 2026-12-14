import { assertSafeExternalUrl, type EphemeralStorePort } from '@eip/security';
import { ExternalDependencyError, UnauthorizedError } from '@eip/shared-kernel';
import {
  SAML,
  ValidateInResponseTo,
  type CacheItem,
  type CacheProvider,
  type SamlConfig,
} from '@node-saml/node-saml';
import { XMLParser } from 'fast-xml-parser';
import type {
  ParsedSamlIdpMetadata,
  SamlProtocolPort,
  SamlValidationResult,
} from '../../../application/interfaces/saml-protocol.port.js';
import type { SamlProviderConfig } from '../../../domain/entities/identity-provider.entity.js';

function createSamlCacheProvider(store: EphemeralStorePort): CacheProvider {
  return {
    async saveAsync(key: string, value: string): Promise<CacheItem | null> {
      await store.set(`saml:req:${key}`, value, 600);
      return { value, createdAt: Date.now() };
    },
    async getAsync(key: string): Promise<string | null> {
      return store.get(`saml:req:${key}`);
    },
    async removeAsync(key: string | null): Promise<string | null> {
      if (!key) return null;
      return store.consume(`saml:req:${key}`);
    },
    async consumeAsync(key: string): Promise<string | null> {
      return store.consume(`saml:req:${key}`);
    },
    async saveIfAbsentAsync(key: string, value: string, expiresAtMs: number): Promise<boolean> {
      const ttlSeconds = Math.max(60, Math.ceil((expiresAtMs - Date.now()) / 1000));
      return store.setIfAbsent(`saml:replay:${key}`, value, ttlSeconds);
    },
  };
}

export class NodeSamlProtocolAdapter implements SamlProtocolPort {
  private readonly cacheProvider: CacheProvider;

  public constructor(
    ephemeralStore: EphemeralStorePort,
    private readonly allowPrivateIdpUrls: boolean,
    private readonly timeoutMs: number,
  ) {
    this.cacheProvider = createSamlCacheProvider(ephemeralStore);
  }

  private buildSamlInstance(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    spSigningCertPem?: string | undefined;
    allowIdpInitiated?: boolean | undefined;
  }): SAML {
    const { config } = params;
    const validateMode = params.allowIdpInitiated
      ? ValidateInResponseTo.ifPresent
      : ValidateInResponseTo.always;

    const samlConfig: SamlConfig = {
      entryPoint: config.idpSsoUrl,
      issuer: config.spEntityId,
      audience: config.spEntityId,
      callbackUrl: config.acsUrl,
      idpCert: config.idpCertificates,
      wantAssertionsSigned: config.wantAssertionsSigned,
      wantAuthnResponseSigned: config.wantAuthnResponseSigned,
      signatureAlgorithm: config.signatureAlgorithm,
      identifierFormat: config.nameIdFormat,
      validateInResponseTo: validateMode,
      requestIdExpirationPeriodMs: 600_000,
      acceptedClockSkewMs: 60_000,
      rejectReplayedAssertions: true,
      cacheProvider: this.cacheProvider,
      ...(config.idpEntityId ? { idpIssuer: config.idpEntityId } : {}),
      ...(config.idpSloUrl ? { logoutUrl: config.idpSloUrl } : {}),
      ...(config.sloUrl ? { logoutCallbackUrl: config.sloUrl } : {}),
      ...(params.spPrivateKeyPem
        ? { privateKey: params.spPrivateKeyPem, decryptionPvk: params.spPrivateKeyPem }
        : {}),
      ...(params.spSigningCertPem ? { publicCert: params.spSigningCertPem } : {}),
    };

    return new SAML(samlConfig);
  }

  public async generateSpMetadata(params: {
    config: SamlProviderConfig;
    spSigningCertPem?: string | undefined;
    spDecryptionCertPem?: string | undefined;
  }): Promise<string> {
    const saml = this.buildSamlInstance({
      config: params.config,
      spSigningCertPem: params.spSigningCertPem,
    });
    return saml.generateServiceProviderMetadata(
      params.spDecryptionCertPem ?? null,
      params.spSigningCertPem ?? null,
    );
  }

  public async createAuthnRequestUrl(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    spSigningCertPem?: string | undefined;
    relayState: string;
    forceAuthn?: boolean | undefined;
  }): Promise<string> {
    const saml = this.buildSamlInstance({
      config: params.config,
      spPrivateKeyPem: params.spPrivateKeyPem,
      spSigningCertPem: params.spSigningCertPem,
    });
    return saml.getAuthorizeUrlAsync(params.relayState, undefined, {
      ...(params.forceAuthn ? { additionalParams: { ForceAuthn: 'true' } } : {}),
    });
  }

  public async validatePostResponse(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    samlResponse: string;
    allowIdpInitiated: boolean;
  }): Promise<SamlValidationResult> {
    const saml = this.buildSamlInstance({
      config: params.config,
      spPrivateKeyPem: params.spPrivateKeyPem,
      allowIdpInitiated: params.allowIdpInitiated,
    });

    try {
      const result = await saml.validatePostResponseAsync({
        SAMLResponse: params.samlResponse,
      });

      const profile = result.profile;
      if (!profile || !profile.nameID) {
        throw new UnauthorizedError('SAML assertion missing NameID');
      }

      return {
        nameId: profile.nameID,
        sessionIndex: profile.sessionIndex,
        attributes: profile as unknown as Record<string, unknown>,
        inResponseTo: typeof profile.inResponseTo === 'string' ? profile.inResponseTo : undefined,
      };
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError(
        err instanceof Error ? `SAML assertion rejected: ${err.message}` : 'SAML validation failed',
      );
    }
  }

  public async createLogoutRequestUrl(params: {
    config: SamlProviderConfig;
    spPrivateKeyPem?: string | undefined;
    nameId: string;
    sessionIndex?: string | undefined;
    relayState?: string | undefined;
  }): Promise<string | null> {
    if (!params.config.idpSloUrl) {
      return null;
    }
    const saml = this.buildSamlInstance({
      config: params.config,
      spPrivateKeyPem: params.spPrivateKeyPem,
    });
    return saml.getLogoutUrlAsync(
      {
        issuer: params.config.spEntityId,
        nameID: params.nameId,
        nameIDFormat: params.config.nameIdFormat,
        ...(params.sessionIndex ? { sessionIndex: params.sessionIndex } : {}),
      },
      params.relayState ?? '',
      {},
    );
  }

  public async validateLogoutRequestOrResponse(params: {
    config: SamlProviderConfig;
    originalQuery?: string | undefined;
    body?: Record<string, string> | undefined;
  }): Promise<{
    loggedOut: boolean;
    nameId?: string | undefined;
    relayState?: string | undefined;
  }> {
    const saml = this.buildSamlInstance({
      config: params.config,
      allowIdpInitiated: true,
    });

    try {
      if (params.originalQuery) {
        const res = await saml.validateRedirectAsync(params.originalQuery);
        return {
          loggedOut: res.loggedOut,
          nameId: res.profile?.nameID,
          relayState: res.relayState,
        };
      }
      if (params.body && params.body['SAMLResponse']) {
        const res = await saml.validatePostResponseAsync(params.body);
        return {
          loggedOut: res.loggedOut,
          nameId: res.profile?.nameID,
        };
      }
      throw new UnauthorizedError('Missing SAML logout payload');
    } catch (err) {
      if (err instanceof UnauthorizedError) throw err;
      throw new UnauthorizedError('Invalid SAML logout message');
    }
  }

  public async fetchAndParseIdpMetadata(metadataUrl: string): Promise<ParsedSamlIdpMetadata> {
    const safeUrl = await assertSafeExternalUrl(metadataUrl, {
      allowPrivateUrls: this.allowPrivateIdpUrls,
    });

    let xmlText: string;
    try {
      const response = await fetch(safeUrl.toString(), {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!response.ok) {
        throw new ExternalDependencyError(
          'SAML',
          `Metadata fetch returned HTTP ${response.status}`,
        );
      }
      xmlText = await response.text();
    } catch (err) {
      if (err instanceof ExternalDependencyError) throw err;
      throw new ExternalDependencyError('SAML', 'Failed to fetch IdP metadata XML', err);
    }

    const parser = new XMLParser({
      ignoreAttributes: false,
      attributeNamePrefix: '@_',
      removeNSPrefix: true,
      processEntities: false, // Prevent XXE attacks
    });

    const parsed = parser.parse(xmlText) as Record<string, unknown>;
    const descriptor = parsed['EntityDescriptor'] as Record<string, unknown> | undefined;
    const entityId = descriptor?.['@_entityID'];
    const idpSso = descriptor?.['IDPSSODescriptor'] as Record<string, unknown> | undefined;

    if (typeof entityId !== 'string' || !idpSso) {
      throw new ExternalDependencyError('SAML', 'Invalid SAML IdP metadata XML structure');
    }

    const ssoServices = Array.isArray(idpSso['SingleSignOnService'])
      ? (idpSso['SingleSignOnService'] as Record<string, unknown>[])
      : idpSso['SingleSignOnService']
        ? [idpSso['SingleSignOnService'] as Record<string, unknown>]
        : [];
    const ssoLocation = ssoServices[0]?.['@_Location'];
    if (typeof ssoLocation !== 'string') {
      throw new ExternalDependencyError('SAML', 'IdP metadata missing SingleSignOnService');
    }

    const sloServices = Array.isArray(idpSso['SingleLogoutService'])
      ? (idpSso['SingleLogoutService'] as Record<string, unknown>[])
      : idpSso['SingleLogoutService']
        ? [idpSso['SingleLogoutService'] as Record<string, unknown>]
        : [];
    const sloLocation =
      typeof sloServices[0]?.['@_Location'] === 'string' ? sloServices[0]['@_Location'] : undefined;

    const keyDescriptors = Array.isArray(idpSso['KeyDescriptor'])
      ? (idpSso['KeyDescriptor'] as Record<string, unknown>[])
      : idpSso['KeyDescriptor']
        ? [idpSso['KeyDescriptor'] as Record<string, unknown>]
        : [];

    const certificates: string[] = [];
    for (const kd of keyDescriptors) {
      const keyInfo = kd['KeyInfo'] as Record<string, unknown> | undefined;
      const x509Data = keyInfo?.['X509Data'] as Record<string, unknown> | undefined;
      const certRaw = x509Data?.['X509Certificate'];
      if (typeof certRaw === 'string' && certRaw.trim().length > 0) {
        certificates.push(certRaw.replace(/\s+/g, ''));
      }
    }

    return {
      entityId,
      ssoUrl: ssoLocation,
      sloUrl: sloLocation,
      certificates,
    };
  }
}
