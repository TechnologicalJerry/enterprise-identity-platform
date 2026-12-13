import type { TrustedTenantContext } from '@eip/tenant-context';
import type { ExternalIdentity } from '../entities/external-identity.entity.js';
import type { User, UserStatus } from '../entities/user.entity.js';

export interface ListUsersFilter {
  readonly page: number;
  readonly pageSize: number;
  readonly status?: UserStatus | undefined;
}

export interface PaginatedUsers {
  readonly items: User[];
  readonly totalItems: number;
}

export interface UserRepositoryPort {
  create(context: TrustedTenantContext, user: User): Promise<void>;
  findById(context: TrustedTenantContext, userId: string): Promise<User | null>;
  findByEmail(context: TrustedTenantContext, email: string): Promise<User | null>;
  listByTenant(context: TrustedTenantContext, filter: ListUsersFilter): Promise<PaginatedUsers>;
  update(context: TrustedTenantContext, user: User): Promise<void>;

  createExternalIdentity(context: TrustedTenantContext, identity: ExternalIdentity): Promise<void>;
  findExternalIdentityBySubject(
    context: TrustedTenantContext,
    providerId: string,
    providerSubject: string,
  ): Promise<ExternalIdentity | null>;
  listExternalIdentitiesByUser(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<ExternalIdentity[]>;
  updateExternalIdentity(context: TrustedTenantContext, identity: ExternalIdentity): Promise<void>;
  deleteExternalIdentity(
    context: TrustedTenantContext,
    userId: string,
    externalIdentityId: string,
  ): Promise<boolean>;
}
