import { and, count, desc, eq } from 'drizzle-orm';
import {
  externalIdentities as externalIdentitiesTable,
  users as usersTable,
  type ExternalIdentityRow,
  type TenantDatabaseContext,
  type UserRow,
} from '@eip/database';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { ExternalIdentity } from '../../domain/entities/external-identity.entity.js';
import {
  User,
  type ProvisionedSource,
  type UserStatus,
} from '../../domain/entities/user.entity.js';
import type {
  ListUsersFilter,
  PaginatedUsers,
  UserRepositoryPort,
} from '../../domain/repositories/user.repository.js';

function mapUserRow(row: UserRow): User {
  return User.rehydrate(row.id, {
    tenantId: row.tenantId,
    email: row.email,
    emailVerified: row.emailVerified,
    displayName: row.displayName,
    givenName: row.givenName,
    familyName: row.familyName,
    externalId: row.externalId,
    provisionedSource: row.provisionedSource as ProvisionedSource,
    scimDeactivatedAt: row.scimDeactivatedAt,
    department: row.department,
    jobTitle: row.jobTitle,
    employeeId: row.employeeId,
    organization: row.organization,
    status: row.status as UserStatus,
    passwordHash: row.passwordHash,
    passwordUpdatedAt: row.passwordUpdatedAt,
    lastLoginAt: row.lastLoginAt,
    profile: row.profile,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    deletedAt: row.deletedAt,
  });
}

function mapExternalIdentityRow(row: ExternalIdentityRow): ExternalIdentity {
  return ExternalIdentity.rehydrate(row.id, {
    tenantId: row.tenantId,
    userId: row.userId,
    providerId: row.providerId,
    providerSubject: row.providerSubject,
    email: row.email,
    attributes: row.attributes,
    lastAuthenticatedAt: row.lastAuthenticatedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

export class DrizzleUserRepository implements UserRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async create(context: TrustedTenantContext, user: User): Promise<void> {
    context.assertMatchesTenant(user.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(usersTable).values({
        id: user.id,
        tenantId: user.tenantId,
        email: user.email,
        emailVerified: user.emailVerified,
        displayName: user.displayName,
        givenName: user.givenName,
        familyName: user.familyName,
        externalId: user.externalId,
        provisionedSource: user.provisionedSource,
        scimDeactivatedAt: user.scimDeactivatedAt,
        department: user.department,
        jobTitle: user.jobTitle,
        employeeId: user.employeeId,
        organization: user.organization,
        status: user.status,
        passwordHash: user.passwordHash,
        passwordUpdatedAt: user.passwordUpdatedAt,
        lastLoginAt: user.lastLoginAt,
        profile: user.profile,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
        deletedAt: user.deletedAt,
      });
    });
  }

  public async findById(context: TrustedTenantContext, userId: string): Promise<User | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(usersTable)
        .where(and(eq(usersTable.id, userId), eq(usersTable.tenantId, context.tenantId)))
        .limit(1);
      const row = rows[0];
      return row ? mapUserRow(row) : null;
    });
  }

  public async findByEmail(context: TrustedTenantContext, email: string): Promise<User | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(usersTable)
        .where(and(eq(usersTable.email, email), eq(usersTable.tenantId, context.tenantId)))
        .limit(1);
      const row = rows[0];
      return row ? mapUserRow(row) : null;
    });
  }

  public async listByTenant(
    context: TrustedTenantContext,
    filter: ListUsersFilter,
  ): Promise<PaginatedUsers> {
    return this.dbContext.withTenant(context, async (tx) => {
      const condition = filter.status
        ? and(eq(usersTable.tenantId, context.tenantId), eq(usersTable.status, filter.status))
        : eq(usersTable.tenantId, context.tenantId);
      const offset = (filter.page - 1) * filter.pageSize;

      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(usersTable).where(condition),
        tx
          .select()
          .from(usersTable)
          .where(condition)
          .orderBy(desc(usersTable.createdAt))
          .limit(filter.pageSize)
          .offset(offset),
      ]);

      return {
        items: rows.map(mapUserRow),
        totalItems: countRows[0]?.value ?? 0,
      };
    });
  }

  public async update(context: TrustedTenantContext, user: User): Promise<void> {
    context.assertMatchesTenant(user.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(usersTable)
        .set({
          emailVerified: user.emailVerified,
          displayName: user.displayName,
          givenName: user.givenName,
          familyName: user.familyName,
          externalId: user.externalId,
          scimDeactivatedAt: user.scimDeactivatedAt,
          department: user.department,
          jobTitle: user.jobTitle,
          employeeId: user.employeeId,
          organization: user.organization,
          status: user.status,
          passwordHash: user.passwordHash,
          passwordUpdatedAt: user.passwordUpdatedAt,
          lastLoginAt: user.lastLoginAt,
          profile: user.profile,
          updatedAt: user.updatedAt,
          deletedAt: user.deletedAt,
        })
        .where(and(eq(usersTable.id, user.id), eq(usersTable.tenantId, context.tenantId)));
    });
  }

  public async createExternalIdentity(
    context: TrustedTenantContext,
    identity: ExternalIdentity,
  ): Promise<void> {
    context.assertMatchesTenant(identity.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(externalIdentitiesTable).values({
        id: identity.id,
        tenantId: identity.tenantId,
        userId: identity.userId,
        providerId: identity.providerId,
        providerSubject: identity.providerSubject,
        email: identity.email,
        attributes: identity.attributes,
        lastAuthenticatedAt: identity.lastAuthenticatedAt,
        createdAt: identity.createdAt,
        updatedAt: identity.updatedAt,
      });
    });
  }

  public async findExternalIdentityBySubject(
    context: TrustedTenantContext,
    providerId: string,
    providerSubject: string,
  ): Promise<ExternalIdentity | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(externalIdentitiesTable)
        .where(
          and(
            eq(externalIdentitiesTable.tenantId, context.tenantId),
            eq(externalIdentitiesTable.providerId, providerId),
            eq(externalIdentitiesTable.providerSubject, providerSubject),
          ),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapExternalIdentityRow(row) : null;
    });
  }

  public async listExternalIdentitiesByUser(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<ExternalIdentity[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(externalIdentitiesTable)
        .where(
          and(
            eq(externalIdentitiesTable.tenantId, context.tenantId),
            eq(externalIdentitiesTable.userId, userId),
          ),
        );
      return rows.map(mapExternalIdentityRow);
    });
  }

  public async updateExternalIdentity(
    context: TrustedTenantContext,
    identity: ExternalIdentity,
  ): Promise<void> {
    context.assertMatchesTenant(identity.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(externalIdentitiesTable)
        .set({
          email: identity.email,
          attributes: identity.attributes,
          lastAuthenticatedAt: identity.lastAuthenticatedAt,
          updatedAt: identity.updatedAt,
        })
        .where(
          and(
            eq(externalIdentitiesTable.id, identity.id),
            eq(externalIdentitiesTable.tenantId, context.tenantId),
          ),
        );
    });
  }

  public async deleteExternalIdentity(
    context: TrustedTenantContext,
    userId: string,
    externalIdentityId: string,
  ): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(externalIdentitiesTable)
        .where(
          and(
            eq(externalIdentitiesTable.id, externalIdentityId),
            eq(externalIdentitiesTable.userId, userId),
            eq(externalIdentitiesTable.tenantId, context.tenantId),
          ),
        )
        .returning({ id: externalIdentitiesTable.id });
      return deleted.length > 0;
    });
  }
}
