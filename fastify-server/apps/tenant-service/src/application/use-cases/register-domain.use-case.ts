import type { TrustedTenantContext } from '@eip/tenant-context';
import {
  DomainAlreadyRegisteredError,
  DomainAlreadyVerifiedByAnotherTenantError,
  TenantInactiveError,
  TenantNotFoundError,
} from '../../domain/errors/tenant.errors.js';
import { TenantDomain } from '../../domain/entities/domain.entity.js';
import type { DomainRepositoryPort } from '../../domain/repositories/domain.repository.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import { DomainName } from '../../domain/value-objects/domain-name.vo.js';
import { toTenantDomainDto, type TenantDomainDto } from '../dto/domain.dto.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export interface RegisterDomainInput {
  readonly domainName: string;
}

export class RegisterDomainUseCase {
  public constructor(
    private readonly tenantRepository: TenantRepositoryPort,
    private readonly domainRepository: DomainRepositoryPort,
    private readonly tokenGenerator: TokenGeneratorPort,
    private readonly expiryHours: number,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    input: RegisterDomainInput,
  ): Promise<TenantDomainDto> {
    const tenant = await this.tenantRepository.findById(context);
    if (!tenant) {
      throw new TenantNotFoundError(context.tenantId);
    }
    if (tenant.status === 'SUSPENDED' || tenant.status === 'DELETED') {
      throw new TenantInactiveError(tenant.id, tenant.status);
    }

    const domainVo = DomainName.create(input.domainName);
    const existingForTenant = await this.domainRepository.findByDomainName(context, domainVo.value);
    if (existingForTenant) {
      throw new DomainAlreadyRegisteredError(domainVo.value);
    }

    const verifiedElsewhere = await this.domainRepository.isDomainVerifiedByAnotherTenant(
      domainVo.value,
      context.tenantId,
    );
    if (verifiedElsewhere) {
      throw new DomainAlreadyVerifiedByAnotherTenantError(domainVo.value);
    }

    const domain = TenantDomain.register({
      id: this.tokenGenerator.generateId(),
      eventId: this.tokenGenerator.generateId(),
      tenantId: context.tenantId,
      domainName: domainVo.value,
      verificationToken: this.tokenGenerator.generateVerificationToken(),
      isPrimary: false,
      expiryHours: this.expiryHours,
      correlationId: context.correlationId,
    });

    await this.domainRepository.create(context, domain);
    return toTenantDomainDto(domain);
  }
}
