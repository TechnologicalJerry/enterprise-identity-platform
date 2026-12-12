import type { TrustedTenantContext } from '@eip/tenant-context';
import { DomainNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';

export class DeleteDomainUseCase {
  public constructor(private readonly domainRepository: DomainRepositoryPort) {}

  public async execute(context: TrustedTenantContext, domainId: string): Promise<void> {
    const deleted = await this.domainRepository.delete(context, domainId);
    if (!deleted) {
      throw new DomainNotFoundError(domainId);
    }
  }
}
