import { DomainRuleError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { DomainNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import { DomainVerificationService } from '../../domain/services/domain-verification.service.js';
import { toTenantDomainDto, type TenantDomainDto } from '../dto/domain.dto.js';
import type { DnsResolverPort } from '../interfaces/dns-resolver.port.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export class RevalidateDomainUseCase {
  private readonly verificationService = new DomainVerificationService();

  public constructor(
    private readonly domainRepository: DomainRepositoryPort,
    private readonly dnsResolver: DnsResolverPort,
    private readonly tokenGenerator: TokenGeneratorPort,
    private readonly revalidationIntervalDays: number,
  ) {}

  public async execute(context: TrustedTenantContext, domainId: string): Promise<TenantDomainDto> {
    const domain = await this.domainRepository.findById(context, domainId);
    if (!domain) {
      throw new DomainNotFoundError(domainId);
    }
    if (domain.status !== 'VERIFIED') {
      throw new DomainRuleError('Only verified domains can be revalidated');
    }

    const expectedTxt = domain.expectedTxtRecordValue;
    const primaryLookup = await this.dnsResolver.resolveTxtRecords(domain.verificationRecordName);
    let matched = this.verificationService.matchesTxtRecords(primaryLookup.records, expectedTxt);

    if (!matched) {
      const rootLookup = await this.dnsResolver.resolveTxtRecords(domain.domainName);
      matched = this.verificationService.matchesTxtRecords(rootLookup.records, expectedTxt);
    }

    if (matched) {
      domain.markVerified({
        revalidationIntervalDays: this.revalidationIntervalDays,
        eventId: this.tokenGenerator.generateId(),
        correlationId: context.correlationId,
      });
    } else {
      domain.markRevalidationFailed({
        reason: `Ownership TXT record '${expectedTxt}' is no longer present in DNS`,
        eventId: this.tokenGenerator.generateId(),
        correlationId: context.correlationId,
      });
    }

    await this.domainRepository.update(context, domain);
    return toTenantDomainDto(domain);
  }
}
