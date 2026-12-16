import type { TenantDatabaseContext } from '@eip/database';
import type {
  ProvisioningAuditBridgePort,
  ProvisioningAuthzBridgePort,
  ProvisioningSessionBridgePort,
} from '../../application/interfaces/provisioning-bridge.port.js';
import { ListProvisioningHistoryUseCase } from '../../application/use-cases/list-provisioning-history.use-case.js';
import { ManageScimTokensUseCase } from '../../application/use-cases/manage-scim-tokens.use-case.js';
import { ScimGroupsUseCase } from '../../application/use-cases/scim-groups.use-case.js';
import { ScimUsersUseCase } from '../../application/use-cases/scim-users.use-case.js';
import type { ProvisioningRepositoryPort } from '../../domain/repositories/provisioning.repository.js';
import { DrizzleProvisioningRepository } from '../repositories/drizzle-provisioning.repository.js';

export interface ProvisioningServiceContainerDeps {
  readonly dbContext: TenantDatabaseContext;
  readonly authzBridge: ProvisioningAuthzBridgePort;
  readonly sessionBridge: ProvisioningSessionBridgePort;
  readonly auditBridge: ProvisioningAuditBridgePort;
  readonly publicBaseUrl: string;
}

export interface ProvisioningServiceContainer {
  readonly repo: ProvisioningRepositoryPort;
  readonly manageTokensUseCase: ManageScimTokensUseCase;
  readonly scimUsersUseCase: ScimUsersUseCase;
  readonly scimGroupsUseCase: ScimGroupsUseCase;
  readonly listHistoryUseCase: ListProvisioningHistoryUseCase;
}

export function createProvisioningServiceContainer(
  deps: ProvisioningServiceContainerDeps,
): ProvisioningServiceContainer {
  const repo = new DrizzleProvisioningRepository(deps.dbContext);
  const scimBaseUrl = `${deps.publicBaseUrl.replace(/\/+$/, '')}/scim/v2`;

  return {
    repo,
    manageTokensUseCase: new ManageScimTokensUseCase(repo, deps.auditBridge),
    scimUsersUseCase: new ScimUsersUseCase(
      repo,
      deps.authzBridge,
      deps.sessionBridge,
      deps.auditBridge,
      scimBaseUrl,
    ),
    scimGroupsUseCase: new ScimGroupsUseCase(repo, deps.authzBridge, scimBaseUrl),
    listHistoryUseCase: new ListProvisioningHistoryUseCase(repo),
  };
}
