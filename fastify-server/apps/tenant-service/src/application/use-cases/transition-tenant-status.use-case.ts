import type { TrustedTenantContext } from '@eip/tenant-context';
import { TenantNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import type { TenantStatus } from '../../domain/value-objects/tenant-status.vo.js';
import { toTenantDto, type TenantDto } from '../dto/tenant.dto.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export interface TransitionTenantStatusInput {
  readonly status: TenantStatus;
  readonly reason?: string | undefined;
}

export class TransitionTenantStatusUseCase {
  public constructor(
    private readonly tenantRepository: TenantRepositoryPort,
    private readonly tokenGenerator: TokenGeneratorPort,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    input: TransitionTenantStatusInput,
  ): Promise<TenantDto> {
    const tenant = await this.tenantRepository.findById(context);
    if (!tenant) {
      throw new TenantNotFoundError(context.tenantId);
    }

    tenant.transitionStatus({
      to: input.status,
      eventId: this.tokenGenerator.generateId(),
      correlationId: context.correlationId,
      reason: input.reason,
    });

    await this.tenantRepository.update(context, tenant);
    const settings = await this.tenantRepository.findSettings(context);
    return toTenantDto(tenant, settings);
  }
}
