import type { PaginationMeta } from '@eip/shared-kernel';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import type { TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';
import { toTenantDto, type TenantDto } from '../dto/tenant.dto.js';

export interface ListTenantsInput {
  readonly page: number;
  readonly pageSize: number;
  readonly status?: TenantStatus | undefined;
}

export interface ListTenantsOutput {
  readonly items: TenantDto[];
  readonly pagination: PaginationMeta;
}

export class ListTenantsUseCase {
  public constructor(private readonly tenantRepository: TenantRepositoryPort) {}

  public async execute(input: ListTenantsInput): Promise<ListTenantsOutput> {
    const { items, totalItems } = await this.tenantRepository.listPlatform({
      page: input.page,
      pageSize: input.pageSize,
      status: input.status,
    });

    return {
      items: items.map((tenant) => toTenantDto(tenant)),
      pagination: {
        page: input.page,
        pageSize: input.pageSize,
        totalItems,
        totalPages: Math.max(1, Math.ceil(totalItems / input.pageSize)),
      },
    };
  }
}
