import { NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { ExternalIdentityDto, UserDto } from '../dto/identity.dto.js';
import { toUserDto } from '../services/session-issuance.service.js';

export interface UserWithIdentitiesDto {
  readonly user: UserDto;
  readonly externalIdentities: ExternalIdentityDto[];
}

export class GetUserUseCase {
  public constructor(private readonly userRepository: UserRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<UserWithIdentitiesDto> {
    const user = await this.userRepository.findById(context, userId);
    if (!user) {
      throw new NotFoundError('User', userId);
    }

    const identities = await this.userRepository.listExternalIdentitiesByUser(context, userId);
    return {
      user: toUserDto(user),
      externalIdentities: identities.map((ident) => ({
        id: ident.id,
        tenantId: ident.tenantId,
        userId: ident.userId,
        providerId: ident.providerId,
        providerSubject: ident.providerSubject,
        email: ident.email,
        attributes: ident.attributes,
        lastAuthenticatedAt: ident.lastAuthenticatedAt
          ? ident.lastAuthenticatedAt.toISOString()
          : null,
        createdAt: ident.createdAt.toISOString(),
      })),
    };
  }
}
