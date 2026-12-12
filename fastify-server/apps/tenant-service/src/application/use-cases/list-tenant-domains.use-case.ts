import type { TrustedTenantContext } from '@eip/tenant-context';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import { toTenantDomainDto, type TenantDomainDto } from '../dto/domain.dto.js';

export class ListTenantDomainsUseCase {
  public constructor(private readonly domainRepository: DomainRepositoryPort) {}

  public async execute(context: TrustedTenantContext): Promise<TenantDomainDto[]> {
    const domains = await this.domainRepository.listByTenant(context);
    return domains.map(toTenantDomainDto);
  }
}
