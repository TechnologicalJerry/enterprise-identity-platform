import { assertSafeExternalUrl, generateUuid, type SecretsManagerPort } from '@eip/security';
import { ConflictError, DomainRuleError, NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  IdentityProvider,
  type IdentityProviderConfig,
  type OidcProviderConfig,
  type ProviderProtocol,
  type ProviderType,
  type SamlProviderConfig,
} from '../../domain/entities/identity-provider.entity.js';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';
import { toIdentityProviderDto, type IdentityProviderDto } from '../dto/identity-provider.dto.js';
import type { FederationAuditWriterPort } from '../interfaces/federated-login.port.js';
import type { OidcProtocolPort } from '../interfaces/oidc-protocol.port.js';
import type { IdentityProviderAdapter } from '../interfaces/provider-adapter.port.js';
import type { SamlProtocolPort } from '../interfaces/saml-protocol.port.js';

export interface ProviderSecretsInput {
  readonly clientSecret?: string | undefined;
  readonly samlPrivateKeyPem?: string | undefined;
  readonly samlSigningCertPem?: string | undefined;
}

export interface CreateIdentityProviderInput {
  readonly name: string;
  readonly providerType: ProviderType;
  readonly protocol: ProviderProtocol;
  readonly enabled?: boolean | undefined;
  readonly isDefault?: boolean | undefined;
  readonly issuer?: string | null | undefined;
  readonly config: IdentityProviderConfig;
  readonly domainIds?: string[] | undefined;
  readonly secrets?: ProviderSecretsInput | undefined;
}

export interface UpdateIdentityProviderInput {
  readonly name?: string | undefined;
  readonly enabled?: boolean | undefined;
  readonly isDefault?: boolean | undefined;
  readonly issuer?: string | null | undefined;
  readonly config?: IdentityProviderConfig | undefined;
  readonly domainIds?: string[] | undefined;
  readonly secrets?: ProviderSecretsInput | undefined;
}

export function buildProviderSecretPath(tenantId: string, providerId: string): string {
  return `eip/tenants/${tenantId}/providers/${providerId}`;
}

export class ManageIdentityProviderUseCase {
  public constructor(
    private readonly providerRepo: IdentityProviderRepositoryPort,
    private readonly secretsManager: SecretsManagerPort,
    private readonly adapters: ReadonlyMap<ProviderType, IdentityProviderAdapter>,
    private readonly oidcProtocol: OidcProtocolPort,
    private readonly samlProtocol: SamlProtocolPort,
    private readonly auditWriter: FederationAuditWriterPort,
    private readonly allowPrivateIdpUrls: boolean,
  ) {}

  private getAdapter(providerType: ProviderType): IdentityProviderAdapter {
    const adapter = this.adapters.get(providerType);
    if (!adapter) {
      throw new DomainRuleError(`Unsupported provider type '${providerType}'`);
    }
    return adapter;
  }

  private async validateExternalEndpoints(
    protocol: ProviderProtocol,
    config: IdentityProviderConfig,
  ): Promise<void> {
    if (protocol === 'OIDC') {
      const oidc = config as OidcProviderConfig;
      if (oidc.discoveryUrl) {
        await assertSafeExternalUrl(oidc.discoveryUrl, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
      if (oidc.authorizationEndpoint) {
        await assertSafeExternalUrl(oidc.authorizationEndpoint, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
      if (oidc.tokenEndpoint) {
        await assertSafeExternalUrl(oidc.tokenEndpoint, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
      if (oidc.jwksUri) {
        await assertSafeExternalUrl(oidc.jwksUri, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
    } else {
      const saml = config as SamlProviderConfig;
      await assertSafeExternalUrl(saml.idpSsoUrl, {
        allowPrivateUrls: this.allowPrivateIdpUrls,
      });
      if (saml.idpSloUrl) {
        await assertSafeExternalUrl(saml.idpSloUrl, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
      if (saml.idpMetadataUrl) {
        await assertSafeExternalUrl(saml.idpMetadataUrl, {
          allowPrivateUrls: this.allowPrivateIdpUrls,
        });
      }
    }
  }

  private async persistSecrets(
    tenantId: string,
    providerId: string,
    secrets?: ProviderSecretsInput,
  ): Promise<string | null> {
    if (!secrets) return null;
    const payload: Record<string, string> = {};
    if (secrets.clientSecret) payload['clientSecret'] = secrets.clientSecret;
    if (secrets.samlPrivateKeyPem) payload['samlPrivateKeyPem'] = secrets.samlPrivateKeyPem;
    if (secrets.samlSigningCertPem) payload['samlSigningCertPem'] = secrets.samlSigningCertPem;
    if (Object.keys(payload).length === 0) return null;

    const secretPath = buildProviderSecretPath(tenantId, providerId);
    await this.secretsManager.writeSecret(secretPath, payload);
    return secretPath;
  }

  public async create(
    context: TrustedTenantContext,
    input: CreateIdentityProviderInput,
  ): Promise<IdentityProviderDto> {
    const domainIds = input.domainIds ?? [];
    if (domainIds.length > 0) {
      const owned = await this.providerRepo.verifyDomainsBelongToTenant(context, domainIds);
      if (!owned) {
        throw new DomainRuleError(
          'One or more domains do not belong to this tenant or are not verified',
        );
      }
    }

    const adapter = this.getAdapter(input.providerType);
    const normalized = adapter.normalizeConfiguration(input.protocol, input.config);
    await this.validateExternalEndpoints(input.protocol, normalized.config);

    const providerId = generateUuid();
    const secretRef = await this.persistSecrets(context.tenantId, providerId, input.secrets);

    const provider = IdentityProvider.create({
      id: providerId,
      tenantId: context.tenantId,
      name: input.name,
      providerType: input.providerType,
      protocol: input.protocol,
      enabled: input.enabled ?? true,
      isDefault: input.isDefault ?? false,
      issuer: input.issuer ?? normalized.issuer,
      config: normalized.config,
      secretRef,
    });

    try {
      if (provider.isDefault) {
        await this.providerRepo.clearDefaultProvider(context, provider.id);
      }
      await this.providerRepo.create(context, provider, domainIds);
    } catch (err) {
      if (secretRef) {
        await this.secretsManager.deleteSecret(secretRef).catch(() => undefined);
      }
      throw err;
    }

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'IDP_CREATED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: {
        providerId: provider.id,
        providerType: provider.providerType,
        protocol: provider.protocol,
        domainCount: domainIds.length,
      },
    });

    return toIdentityProviderDto(provider, domainIds);
  }

  public async update(
    context: TrustedTenantContext,
    providerId: string,
    input: UpdateIdentityProviderInput,
  ): Promise<IdentityProviderDto> {
    const provider = await this.providerRepo.findById(context, providerId);
    if (!provider) {
      throw new NotFoundError('IdentityProvider', providerId);
    }

    if (input.domainIds !== undefined && input.domainIds.length > 0) {
      const owned = await this.providerRepo.verifyDomainsBelongToTenant(context, input.domainIds);
      if (!owned) {
        throw new DomainRuleError(
          'One or more domains do not belong to this tenant or are not verified',
        );
      }
    }

    let nextConfig = provider.config;
    let nextIssuer = input.issuer !== undefined ? input.issuer : provider.issuer;
    if (input.config !== undefined) {
      const adapter = this.getAdapter(provider.providerType);
      const normalized = adapter.normalizeConfiguration(provider.protocol, input.config);
      await this.validateExternalEndpoints(provider.protocol, normalized.config);
      nextConfig = normalized.config;
      if (input.issuer === undefined) {
        nextIssuer = normalized.issuer;
      }
    }

    let nextSecretRef = provider.secretRef;
    if (input.secrets) {
      const existingSecrets = nextSecretRef
        ? ((await this.secretsManager.readSecret(nextSecretRef)) ?? {})
        : {};
      const merged: Record<string, string> = {
        ...existingSecrets,
        ...(input.secrets.clientSecret ? { clientSecret: input.secrets.clientSecret } : {}),
        ...(input.secrets.samlPrivateKeyPem
          ? { samlPrivateKeyPem: input.secrets.samlPrivateKeyPem }
          : {}),
        ...(input.secrets.samlSigningCertPem
          ? { samlSigningCertPem: input.secrets.samlSigningCertPem }
          : {}),
      };
      if (Object.keys(merged).length > 0) {
        const path = nextSecretRef ?? buildProviderSecretPath(context.tenantId, provider.id);
        await this.secretsManager.writeSecret(path, merged);
        nextSecretRef = path;
      }
    }

    provider.update({
      name: input.name,
      enabled: input.enabled,
      isDefault: input.isDefault,
      issuer: nextIssuer,
      config: nextConfig,
      secretRef: nextSecretRef,
    });

    if (input.isDefault === true) {
      await this.providerRepo.clearDefaultProvider(context, provider.id);
    }

    await this.providerRepo.update(context, provider, input.domainIds);
    const domainIds =
      input.domainIds ?? (await this.providerRepo.listDomainIdsByProvider(context, provider.id));

    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'IDP_UPDATED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { providerId: provider.id, enabled: provider.enabled },
    });

    return toIdentityProviderDto(provider, domainIds);
  }

  public async getById(
    context: TrustedTenantContext,
    providerId: string,
  ): Promise<IdentityProviderDto> {
    const provider = await this.providerRepo.findById(context, providerId);
    if (!provider) {
      throw new NotFoundError('IdentityProvider', providerId);
    }
    const domainIds = await this.providerRepo.listDomainIdsByProvider(context, providerId);
    return toIdentityProviderDto(provider, domainIds);
  }

  public async list(context: TrustedTenantContext): Promise<IdentityProviderDto[]> {
    const providers = await this.providerRepo.listByTenant(context);
    return Promise.all(
      providers.map(async (provider) => {
        const domainIds = await this.providerRepo.listDomainIdsByProvider(context, provider.id);
        return toIdentityProviderDto(provider, domainIds);
      }),
    );
  }

  public async delete(context: TrustedTenantContext, providerId: string): Promise<void> {
    const provider = await this.providerRepo.findById(context, providerId);
    if (!provider) {
      throw new NotFoundError('IdentityProvider', providerId);
    }
    const deleted = await this.providerRepo.delete(context, providerId);
    if (!deleted) {
      throw new ConflictError('IdentityProvider could not be deleted');
    }
    if (provider.secretRef) {
      await this.secretsManager.deleteSecret(provider.secretRef).catch(() => undefined);
    }
    await this.auditWriter.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'IDP_DELETED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { providerId },
    });
  }

  public async testConnectivity(
    context: TrustedTenantContext,
    providerId: string,
  ): Promise<{
    reachable: boolean;
    protocol: ProviderProtocol;
    issuer: string | null;
    details: Record<string, unknown>;
  }> {
    const provider = await this.providerRepo.findById(context, providerId);
    if (!provider) {
      throw new NotFoundError('IdentityProvider', providerId);
    }

    if (provider.protocol === 'OIDC') {
      const oidc = provider.config as OidcProviderConfig;
      const discovered = await this.oidcProtocol.discover(oidc);
      provider.markValidated();
      await this.providerRepo.update(context, provider);
      return {
        reachable: true,
        protocol: 'OIDC',
        issuer: discovered.issuer,
        details: {
          authorizationEndpoint: discovered.authorizationEndpoint,
          tokenEndpoint: discovered.tokenEndpoint,
          jwksUri: discovered.jwksUri ?? null,
          endSessionEndpoint: discovered.endSessionEndpoint ?? null,
        },
      };
    }

    const saml = provider.config as SamlProviderConfig;
    let parsedMetadata: Record<string, unknown> = {
      idpSsoUrl: saml.idpSsoUrl,
      certificateCount: saml.idpCertificates.length,
    };
    if (saml.idpMetadataUrl) {
      const metadata = await this.samlProtocol.fetchAndParseIdpMetadata(saml.idpMetadataUrl);
      parsedMetadata = {
        entityId: metadata.entityId,
        ssoUrl: metadata.ssoUrl,
        sloUrl: metadata.sloUrl ?? null,
        certificateCount: metadata.certificates.length,
      };
    }
    provider.markValidated();
    await this.providerRepo.update(context, provider);

    return {
      reachable: true,
      protocol: 'SAML',
      issuer: provider.issuer,
      details: parsedMetadata,
    };
  }
}
