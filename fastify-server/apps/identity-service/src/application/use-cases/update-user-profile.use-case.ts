import type { PasswordHasherPort } from '@eip/security';
import { NotFoundError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { UserDto } from '../dto/identity.dto.js';
import { toUserDto } from '../services/session-issuance.service.js';

export interface UpdateUserProfileInput {
  readonly displayName?: string | null | undefined;
  readonly givenName?: string | null | undefined;
  readonly familyName?: string | null | undefined;
  readonly emailVerified?: boolean | undefined;
  readonly password?: string | undefined;
  readonly profile?: Record<string, unknown> | undefined;
}

export class UpdateUserProfileUseCase {
  public constructor(
    private readonly userRepository: UserRepositoryPort,
    private readonly passwordHasher: PasswordHasherPort,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    userId: string,
    input: UpdateUserProfileInput,
  ): Promise<UserDto> {
    const user = await this.userRepository.findById(context, userId);
    if (!user) {
      throw new NotFoundError('User', userId);
    }

    user.updateProfile({
      displayName: input.displayName,
      givenName: input.givenName,
      familyName: input.familyName,
      emailVerified: input.emailVerified,
      profile: input.profile,
    });

    if (input.password !== undefined) {
      const hash = await this.passwordHasher.hash(input.password);
      user.setPasswordHash(hash);
    }

    await this.userRepository.update(context, user);
    return toUserDto(user);
  }
}
