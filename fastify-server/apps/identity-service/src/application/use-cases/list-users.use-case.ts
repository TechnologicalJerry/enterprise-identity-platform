import type { PaginationMeta } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { UserStatus } from '../../domain/entities/user.entity.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { UserDto } from '../dto/identity.dto.js';
import { toUserDto } from '../services/session-issuance.service.js';

export class ListUsersUseCase {
  public constructor(private readonly userRepository: UserRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    input: { page: number; pageSize: number; status?: UserStatus | undefined },
  ): Promise<{ items: UserDto[]; pagination: PaginationMeta }> {
    const { items, totalItems } = await this.userRepository.listByTenant(context, input);
    return {
      items: items.map(toUserDto),
      pagination: {
        page: input.page,
        pageSize: input.pageSize,
        totalItems,
        totalPages: Math.max(1, Math.ceil(totalItems / input.pageSize)),
      },
    };
  }
}
