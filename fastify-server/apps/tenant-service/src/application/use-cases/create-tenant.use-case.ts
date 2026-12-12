import { TenantSettings } from '../../domain/entities/tenant-settings.entity.js';
import { Tenant } from '../../domain/entities/tenant.entity.js';
import { TenantSlugTakenError } from '../../domain/errors/tenant.errors.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import type { IsolationTier } from '../../domain/value-objects/tenant-status.vo.js';
import { toTenantDto, type TenantDto } from '../dto/tenant.dto.js';
import type { TokenGeneratorPort } from '../interfaces/token-generator.port.js';

export interface CreateTenantInput {
  readonly name: string;
  readonly slug: string;
  readonly organizationName: string;
  readonly isolationTier?: IsolationTier | undefined;
  readonly correlationId?: string | undefined;
}

export class CreateTenantUseCase {
  public constructor(
    private readonly tenantRepository: TenantRepositoryPort,
    private readonly tokenGenerator: TokenGeneratorPort,
  ) {}

  public async execute(input: CreateTenantInput): Promise<TenantDto> {
    const normalizedSlug = input.slug.trim().toLowerCase();
    const existing = await this.tenantRepository.findBySlugPlatform(normalizedSlug);
    if (existing) {
      throw new TenantSlugTakenError(normalizedSlug);
    }

    const tenant = Tenant.create({
      id: this.tokenGenerator.generateId(),
      eventId: this.tokenGenerator.generateId(),
      name: input.name,
      slug: normalizedSlug,
      organizationName: input.organizationName,
      isolationTier: input.isolationTier,
      correlationId: input.correlationId,
    });

    const settings = TenantSettings.createDefault({
      id: this.tokenGenerator.generateId(),
      tenantId: tenant.id,
    });

    await this.tenantRepository.createWithSettings(tenant, settings);
    return toTenantDto(tenant, settings);
  }
}
