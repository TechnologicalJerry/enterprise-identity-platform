import type { TrustedTenantContext } from '@eip/tenant-context';
import { TenantNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import { toTenantDto, type TenantDto } from '../dto/tenant.dto.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export interface UpdateTenantInput {
  readonly name?: string | undefined;
  readonly organizationName?: string | undefined;
}

export class UpdateTenantUseCase {
  public constructor(
    private readonly tenantRepository: TenantRepositoryPort,
    private readonly tokenGenerator: TokenGeneratorPort,
  ) {}

  public async execute(
    context: TrustedTenantContext,
    input: UpdateTenantInput,
  ): Promise<TenantDto> {
    const tenant = await this.tenantRepository.findById(context);
    if (!tenant) {
      throw new TenantNotFoundError(context.tenantId);
    }

    tenant.updateDetails({
      name: input.name,
      organizationName: input.organizationName,
      eventId: this.tokenGenerator.generateId(),
      correlationId: context.correlationId,
    });

    await this.tenantRepository.update(context, tenant);
    const settings = await this.tenantRepository.findSettings(context);
    return toTenantDto(tenant, settings);
  }
}
