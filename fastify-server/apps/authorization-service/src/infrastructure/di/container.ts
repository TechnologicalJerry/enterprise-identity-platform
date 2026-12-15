import type { TenantDatabaseContext } from '@eip/database';
import { InMemoryEphemeralStore, type EphemeralStorePort } from '@eip/security';
import type { AuthzAuditWriterPort } from '../../application/interfaces/authz-audit.port.js';
import { EvaluateAuthorizationUseCase } from '../../application/use-cases/evaluate-authorization.use-case.js';
import { ManageMappingsUseCase } from '../../application/use-cases/manage-mappings.use-case.js';
import { ManageRolesUseCase } from '../../application/use-cases/manage-roles.use-case.js';
import { ReconcileGroupRolesUseCase } from '../../application/use-cases/reconcile-group-roles.use-case.js';
import type { AuthorizationRepositoryPort } from '../../domain/repositories/authorization.repository.js';
import { DrizzleAuthorizationRepository } from '../repositories/drizzle-authorization.repository.js';

export interface AuthorizationServiceContainerDeps {
  readonly dbContext: TenantDatabaseContext;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly auditWriter: AuthzAuditWriterPort;
}

export interface AuthorizationServiceContainer {
  readonly authzRepo: AuthorizationRepositoryPort;
  readonly evaluator: EvaluateAuthorizationUseCase;
  readonly manageRolesUseCase: ManageRolesUseCase;
  readonly manageMappingsUseCase: ManageMappingsUseCase;
  readonly reconcileGroupRolesUseCase: ReconcileGroupRolesUseCase;
}

export function createAuthorizationServiceContainer(
  deps: AuthorizationServiceContainerDeps,
): AuthorizationServiceContainer {
  const authzRepo = new DrizzleAuthorizationRepository(deps.dbContext);
  const ephemeralStore = deps.ephemeralStore ?? new InMemoryEphemeralStore();
  const evaluator = new EvaluateAuthorizationUseCase(authzRepo, ephemeralStore);

  return {
    authzRepo,
    evaluator,
    manageRolesUseCase: new ManageRolesUseCase(authzRepo, evaluator, deps.auditWriter),
    manageMappingsUseCase: new ManageMappingsUseCase(authzRepo, deps.auditWriter),
    reconcileGroupRolesUseCase: new ReconcileGroupRolesUseCase(authzRepo, evaluator),
  };
}
