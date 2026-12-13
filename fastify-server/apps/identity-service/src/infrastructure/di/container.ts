import type { TenantDatabaseContext } from '@eip/database';
import {
  Argon2PasswordHasher,
  InMemoryEphemeralStore,
  JwtTokenService,
  type EphemeralStorePort,
  type PasswordHasherPort,
} from '@eip/security';
import type { TenantPolicyReaderPort } from '../../application/interfaces/tenant-policy-reader.port.js';
import { SessionIssuanceService } from '../../application/services/session-issuance.service.js';
import {
  CompleteFederatedLoginUseCase,
  type JitAuthorizationBridgePort,
} from '../../application/use-cases/complete-federated-login.use-case.js';
import { CreateUserUseCase } from '../../application/use-cases/create-user.use-case.js';
import { GetUserUseCase } from '../../application/use-cases/get-user.use-case.js';
import { LinkExternalIdentityUseCase } from '../../application/use-cases/link-external-identity.use-case.js';
import { ListAuthAuditEventsUseCase } from '../../application/use-cases/list-auth-audit-events.use-case.js';
import { ListUserSessionsUseCase } from '../../application/use-cases/list-user-sessions.use-case.js';
import { ListUsersUseCase } from '../../application/use-cases/list-users.use-case.js';
import { LocalLoginUseCase } from '../../application/use-cases/local-login.use-case.js';
import { LogoutUseCase } from '../../application/use-cases/logout.use-case.js';
import { RefreshTokenUseCase } from '../../application/use-cases/refresh-token.use-case.js';
import { RevokeSessionUseCase } from '../../application/use-cases/revoke-session.use-case.js';
import { TransitionUserStatusUseCase } from '../../application/use-cases/transition-user-status.use-case.js';
import { UpdateUserProfileUseCase } from '../../application/use-cases/update-user-profile.use-case.js';
import { ValidateSessionUseCase } from '../../application/use-cases/validate-session.use-case.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { SessionRepositoryPort } from '../../domain/repositories/session.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import { DrizzleTenantPolicyReader } from '../adapters/drizzle-tenant-policy-reader.adapter.js';
import { DrizzleAuthAuditRepository } from '../repositories/drizzle-audit.repository.js';
import { DrizzleSessionRepository } from '../repositories/drizzle-session.repository.js';
import { DrizzleUserRepository } from '../repositories/drizzle-user.repository.js';

export interface IdentityServiceContainerDeps {
  readonly dbContext: TenantDatabaseContext;
  readonly ephemeralStore?: EphemeralStorePort | undefined;
  readonly passwordHasher?: PasswordHasherPort | undefined;
  readonly tenantPolicyReader?: TenantPolicyReaderPort | undefined;
  readonly jitAuthzBridge?: JitAuthorizationBridgePort | undefined;
  readonly onUserDeactivated?: ((tenantId: string, userId: string) => Promise<void>) | undefined;
  readonly jwtSigningSecret: string;
  readonly jwtIssuer: string;
  readonly jwtAudience: string;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlDays: number;
}

export interface IdentityServiceContainer {
  readonly userRepository: UserRepositoryPort;
  readonly sessionRepository: SessionRepositoryPort;
  readonly auditRepository: AuthAuditRepositoryPort;
  readonly ephemeralStore: EphemeralStorePort;
  readonly jwtTokenService: JwtTokenService;
  readonly createUserUseCase: CreateUserUseCase;
  readonly getUserUseCase: GetUserUseCase;
  readonly listUsersUseCase: ListUsersUseCase;
  readonly updateUserProfileUseCase: UpdateUserProfileUseCase;
  readonly transitionUserStatusUseCase: TransitionUserStatusUseCase;
  readonly linkExternalIdentityUseCase: LinkExternalIdentityUseCase;
  readonly localLoginUseCase: LocalLoginUseCase;
  readonly refreshTokenUseCase: RefreshTokenUseCase;
  readonly logoutUseCase: LogoutUseCase;
  readonly validateSessionUseCase: ValidateSessionUseCase;
  readonly listUserSessionsUseCase: ListUserSessionsUseCase;
  readonly revokeSessionUseCase: RevokeSessionUseCase;
  readonly completeFederatedLoginUseCase: CompleteFederatedLoginUseCase;
  readonly listAuthAuditEventsUseCase: ListAuthAuditEventsUseCase;
}

export function createIdentityServiceContainer(
  deps: IdentityServiceContainerDeps,
): IdentityServiceContainer {
  const userRepository = new DrizzleUserRepository(deps.dbContext);
  const sessionRepository = new DrizzleSessionRepository(deps.dbContext);
  const auditRepository = new DrizzleAuthAuditRepository(deps.dbContext);
  const tenantPolicyReader =
    deps.tenantPolicyReader ?? new DrizzleTenantPolicyReader(deps.dbContext);
  const ephemeralStore = deps.ephemeralStore ?? new InMemoryEphemeralStore();
  const passwordHasher = deps.passwordHasher ?? new Argon2PasswordHasher();

  const jwtTokenService = new JwtTokenService({
    signingSecret: deps.jwtSigningSecret,
    issuer: deps.jwtIssuer,
    audience: deps.jwtAudience,
    accessTokenTtlSeconds: deps.accessTokenTtlSeconds,
  });

  const sessionIssuance = new SessionIssuanceService(
    sessionRepository,
    jwtTokenService,
    ephemeralStore,
    deps.refreshTokenTtlDays,
  );

  return {
    userRepository,
    sessionRepository,
    auditRepository,
    ephemeralStore,
    jwtTokenService,
    createUserUseCase: new CreateUserUseCase(userRepository, passwordHasher, auditRepository),
    getUserUseCase: new GetUserUseCase(userRepository),
    listUsersUseCase: new ListUsersUseCase(userRepository),
    updateUserProfileUseCase: new UpdateUserProfileUseCase(userRepository, passwordHasher),
    transitionUserStatusUseCase: new TransitionUserStatusUseCase(
      userRepository,
      sessionRepository,
      ephemeralStore,
      auditRepository,
      deps.onUserDeactivated,
    ),
    linkExternalIdentityUseCase: new LinkExternalIdentityUseCase(userRepository, auditRepository),
    localLoginUseCase: new LocalLoginUseCase(
      tenantPolicyReader,
      userRepository,
      passwordHasher,
      sessionIssuance,
      auditRepository,
    ),
    refreshTokenUseCase: new RefreshTokenUseCase(
      tenantPolicyReader,
      userRepository,
      sessionRepository,
      jwtTokenService,
      ephemeralStore,
      auditRepository,
      deps.refreshTokenTtlDays,
    ),
    logoutUseCase: new LogoutUseCase(sessionRepository, ephemeralStore, auditRepository),
    validateSessionUseCase: new ValidateSessionUseCase(
      jwtTokenService,
      sessionRepository,
      userRepository,
      tenantPolicyReader,
      ephemeralStore,
    ),
    listUserSessionsUseCase: new ListUserSessionsUseCase(sessionRepository),
    revokeSessionUseCase: new RevokeSessionUseCase(
      sessionRepository,
      ephemeralStore,
      auditRepository,
    ),
    completeFederatedLoginUseCase: new CompleteFederatedLoginUseCase(
      tenantPolicyReader,
      userRepository,
      sessionIssuance,
      auditRepository,
      deps.jitAuthzBridge,
    ),
    listAuthAuditEventsUseCase: new ListAuthAuditEventsUseCase(auditRepository),
  };
}
