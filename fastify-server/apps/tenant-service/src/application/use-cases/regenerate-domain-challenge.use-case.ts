import type { TrustedTenantContext } from '@eip/tenant-context';
import { DomainNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import { toTenantDomainDto, type TenantDomainDto } from '../dto/domain.dto.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export class RegenerateDomainChallengeUseCase {
  public constructor(
    private readonly domainRepository: DomainRepositoryPort,
    private readonly tokenGenerator: TokenGeneratorPort,
    private readonly expiryHours: number,
  ) {}

  public async execute(context: TrustedTenantContext, domainId: string): Promise<TenantDomainDto> {
    const domain = await this.domainRepository.findById(context, domainId);
    if (!domain) {
      throw new DomainNotFoundError(domainId);
    }

    domain.regenerateChallenge({
      verificationToken: this.tokenGenerator.generateVerificationToken(),
      expiryHours: this.expiryHours,
    });

    await this.domainRepository.update(context, domain);
    return toTenantDomainDto(domain);
  }
}
