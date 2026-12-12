import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  DomainAlreadyVerifiedByAnotherTenantError,
  DomainNotFoundError,
  DomainVerificationExpiredError,
  TenantInactiveError,
  TenantNotFoundError,
} from '../../domain/errors/tenant.errors.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import { DomainVerificationService } from '../../domain/services/domain-verification.service.js';
import { toTenantDomainDto, type TenantDomainDto } from '../dto/domain.dto.js';
import type { DnsResolverPort } from '../interfaces/dns-resolver.port.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export interface VerifyDomainInput {
  readonly domainId: string;
  readonly setAsPrimary?: boolean | undefined;
}

export class VerifyDomainUseCase {
  private readonly verificationService = new DomainVerificationService();

  public constructor(
    private readonly tenantRepository: TenantRepositoryPort,
    private readonly domainRepository: DomainRepositoryPort,
    private readonly dnsResolver: DnsResolverPort,
    private readonly tokenGenerator: TokenGeneratorPort,
    private readonly revalidationIntervalDays: number,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    input: VerifyDomainInput,
  ): Promise<TenantDomainDto> {
    const tenant = await this.tenantRepository.findById(context);
    if (!tenant) {
      throw new TenantNotFoundError(context.tenantId);
    }
    if (tenant.status === 'SUSPENDED' || tenant.status === 'DELETED') {
      throw new TenantInactiveError(tenant.id, tenant.status);
    }

    const domain = await this.domainRepository.findById(context, input.domainId);
    if (!domain) {
      throw new DomainNotFoundError(input.domainId);
    }

    if (domain.isChallengeExpired()) {
      domain.recordVerificationFailure({
        reason: 'Verification challenge expired before DNS TXT record was validated',
      });
      await this.domainRepository.update(context, domain);
      throw new DomainVerificationExpiredError(domain.domainName);
    }

    const verifiedElsewhere = await this.domainRepository.isDomainVerifiedByAnotherTenant(
      domain.domainName,
      context.tenantId,
    );
    if (verifiedElsewhere) {
      throw new DomainAlreadyVerifiedByAnotherTenantError(domain.domainName);
    }

    const expectedTxt = domain.expectedTxtRecordValue;
    const primaryLookup = await this.dnsResolver.resolveTxtRecords(domain.verificationRecordName);
    let matched = this.verificationService.matchesTxtRecords(primaryLookup.records, expectedTxt);
    let lookupError = primaryLookup.error;

    if (!matched) {
      const rootLookup = await this.dnsResolver.resolveTxtRecords(domain.domainName);
      matched = this.verificationService.matchesTxtRecords(rootLookup.records, expectedTxt);
      if (!matched && !lookupError) {
        lookupError = rootLookup.error;
      }
    }

    if (matched) {
      domain.markVerified({
        revalidationIntervalDays: this.revalidationIntervalDays,
        eventId: this.tokenGenerator.generateId(),
        correlationId: context.correlationId,
      });

      if (input.setAsPrimary) {
        await this.domainRepository.clearPrimaryDomain(context, domain.id);
        domain.setPrimary(true);
      }
    } else {
      domain.recordVerificationFailure({
        reason: lookupError
          ? `DNS TXT lookup failed: ${lookupError}`
          : `Expected TXT record '${expectedTxt}' not found at '${domain.verificationRecordName}'`,
      });
    }

    await this.domainRepository.update(context, domain);
    return toTenantDomainDto(domain);
  }
}
