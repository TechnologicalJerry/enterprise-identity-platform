import type { TrustedTenantContext } from '@eip/tenant-context';
import type { AuthMethod } from '../../domain/entities/tenant-settings.entity.js';
import { TenantInactiveError, TenantNotFoundError } from '../../domain/errors/tenant.errors.js';
import type { TenantRepositoryPort } from '../../domain/repositories/tenant.repository.js';
import { toTenantSettingsDto, type TenantSettingsDto } from '../dto/tenant.dto.js';

export interface UpdateTenantSettingsInput {
  readonly allowLocalAuth?: boolean | undefined;
  readonly enforceSso?: boolean | undefined;
  readonly requireMfa?: boolean | undefined;
  readonly allowedAuthMethods?: AuthMethod[] | undefined;
  readonly sessionTtlSeconds?: number | undefined;
  readonly idleTimeoutSeconds?: number | undefined;
  readonly jitProvisioningEnabled?: boolean | undefined;
  readonly metadata?: Record<string, unknown> | undefined;
}

export class UpdateTenantSettingsUseCase {
  public constructor(private readonly tenantRepository: TenantRepositoryPort) {}

  public async execute(
    context: TrustedTenantContext,
    input: UpdateTenantSettingsInput,
  ): Promise<TenantSettingsDto> {
    const tenant = await this.tenantRepository.findById(context);
    if (!tenant) {
      throw new TenantNotFoundError(context.tenantId);
    }
    if (tenant.status === 'DELETED') {
      throw new TenantInactiveError(tenant.id, tenant.status);
    }

    const settings = await this.tenantRepository.findSettings(context);
    if (!settings) {
      throw new TenantNotFoundError(`TenantSettings(${context.tenantId})`);
    }

    settings.update(input);
    await this.tenantRepository.updateSettings(context, settings);
    return toTenantSettingsDto(settings);
  }
}
