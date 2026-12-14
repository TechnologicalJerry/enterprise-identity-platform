import { DomainRuleError } from '@eip/shared-kernel';
import type { IdentityProviderRepositoryPort } from '../../domain/repositories/identity-provider.repository.js';

export interface EmailFirstDiscoveryResult {
  readonly strategy: 'SSO' | 'LOCAL';
  readonly domain: string;
  readonly tenantId: string;
  readonly tenantSlug: string;
  readonly enforceSso: boolean;
  readonly allowLocalAuth: boolean;
  readonly provider?:
    | {
        readonly id: string;
        readonly name: string;
        readonly providerType: string;
        readonly protocol: 'OIDC' | 'SAML';
      }
    | undefined;
}

export class EmailFirstDiscoverUseCase {
  public constructor(private readonly providerRepo: IdentityProviderRepositoryPort) {}

  public async execute(email: string): Promise<EmailFirstDiscoveryResult | null> {
    const trimmed = email.trim().toLowerCase();
    const atIndex = trimmed.lastIndexOf('@');
    if (atIndex <= 0 || atIndex === trimmed.length - 1) {
      throw new DomainRuleError('Invalid email address');
    }
    const domain = trimmed.slice(atIndex + 1);

    const resolved = await this.providerRepo.resolveEnabledProviderForDomain(domain);
    if (!resolved || resolved.tenantStatus !== 'ACTIVE') {
      // Return null cleanly so presentation layer avoids tenant/domain enumeration
      return null;
    }

    if (resolved.provider && resolved.provider.enabled) {
      if (resolved.allowedAuthMethods.includes(resolved.provider.protocol)) {
        return {
          strategy: 'SSO',
          domain,
          tenantId: resolved.tenantId,
          tenantSlug: resolved.tenantSlug,
          enforceSso: resolved.enforceSso,
          allowLocalAuth: resolved.allowLocalAuth,
          provider: {
            id: resolved.provider.id,
            name: resolved.provider.name,
            providerType: resolved.provider.providerType,
            protocol: resolved.provider.protocol,
          },
        };
      }
    }

    if (
      resolved.allowLocalAuth &&
      !resolved.enforceSso &&
      resolved.allowedAuthMethods.includes('LOCAL')
    ) {
      return {
        strategy: 'LOCAL',
        domain,
        tenantId: resolved.tenantId,
        tenantSlug: resolved.tenantSlug,
        enforceSso: resolved.enforceSso,
        allowLocalAuth: resolved.allowLocalAuth,
      };
    }

    return null;
  }
}
