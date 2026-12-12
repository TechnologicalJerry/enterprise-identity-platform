import { ValidationError } from '@eip/shared-kernel';
import { DomainNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import { DomainName } from '../../domain/value-objects/domain-name.vo.js';
import type { VerifiedDomainResolutionDto } from '../dto/domain.dto.js';

export interface ResolveVerifiedDomainInput {
  readonly domain?: string | undefined;
  readonly email?: string | undefined;
}

export class ResolveVerifiedDomainUseCase {
  public constructor(private readonly domainRepository: DomainRepositoryPort) {}

  public async execute(input: ResolveVerifiedDomainInput): Promise<VerifiedDomainResolutionDto> {
    let domainVo: DomainName;
    if (input.email) {
      domainVo = DomainName.extractFromEmail(input.email);
    } else if (input.domain) {
      domainVo = DomainName.create(input.domain);
    } else {
      throw new ValidationError('Either domain or email query parameter is required');
    }

    const resolved = await this.domainRepository.resolveVerifiedDomain(domainVo.value);
    if (!resolved || !resolved.tenant.isOperational()) {
      throw new DomainNotFoundError(domainVo.value);
    }

    return {
      tenantId: resolved.tenant.id,
      tenantSlug: resolved.tenant.slug,
      tenantName: resolved.tenant.name,
      organizationName: resolved.tenant.organizationName,
      domainId: resolved.domain.id,
      domainName: resolved.domain.domainName,
      verifiedAt: resolved.domain.verifiedAt ? resolved.domain.verifiedAt.toISOString() : null,
    };
  }
}
