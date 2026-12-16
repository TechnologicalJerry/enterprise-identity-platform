import type { PaginationMeta } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type {
  ProvisioningHistoryRecord,
  ProvisioningRepositoryPort,
} from '../../domain/repositories/provisioning.repository.js';

export class ListProvisioningHistoryUseCase {
  public constructor(private readonly repo: ProvisioningRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    page: number,
    pageSize: number,
  ): Promise<{ items: ProvisioningHistoryRecord[]; pagination: PaginationMeta }> {
    const { items, totalItems } = await this.repo.listHistory(context, page, pageSize);
    return {
      items,
      pagination: {
        page,
        pageSize,
        totalItems,
        totalPages: Math.max(1, Math.ceil(totalItems / pageSize)),
      },
    };
  }
}
