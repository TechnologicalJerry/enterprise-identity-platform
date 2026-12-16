import { and, asc, count, desc, eq, ne, or } from 'drizzle-orm';
import {
  groupMemberships as groupMembershipsTable,
  groups as groupsTable,
  provisioningHistory as historyTable,
  scimIdempotencyRecords as idempotencyTable,
  scimTokens as scimTokensTable,
  users as usersTable,
  type GroupRow,
  type ScimTokenRow,
  type TenantDatabaseContext,
  type UserRow,
} from '@eip/database';
import { generateUuid } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { ScimGroup, type GroupSource } from '../../domain/entities/scim-group.entity.js';
import { ScimToken } from '../../domain/entities/scim-token.entity.js';
import type {
  ProvisioningHistoryRecord,
  ProvisioningRepositoryPort,
  ScimUserRecord,
} from '../../domain/repositories/provisioning.repository.js';
import type { ScimFilterAst } from '../../domain/services/scim-filter-parser.js';
import { compileScimGroupFilter, compileScimUserFilter } from './scim-filter-compiler.js';

function mapUserRow(row: UserRow): ScimUserRecord {
  return {
    id: row.id,
    tenantId: row.tenantId,
    email: row.email,
    emailVerified: row.emailVerified,
    displayName: row.displayName,
    givenName: row.givenName,
    familyName: row.familyName,
    externalId: row.externalId,
    provisionedSource: row.provisionedSource as ScimUserRecord['provisionedSource'],
    scimDeactivatedAt: row.scimDeactivatedAt,
    department: row.department,
    jobTitle: row.jobTitle,
    employeeId: row.employeeId,
    organization: row.organization,
    status: row.status as ScimUserRecord['status'],
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function mapGroupRow(row: GroupRow): ScimGroup {
  return ScimGroup.rehydrate(row.id, {
    tenantId: row.tenantId,
    externalId: row.externalId,
    displayName: row.displayName,
    description: row.description,
    source: row.source as GroupSource,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  });
}

function mapTokenRow(row: ScimTokenRow): ScimToken {
  return ScimToken.rehydrate(row.id, {
    tenantId: row.tenantId,
    name: row.name,
    tokenPrefix: row.tokenPrefix,
    tokenHash: row.tokenHash,
    createdBy: row.createdBy,
    expiresAt: row.expiresAt,
    lastUsedAt: row.lastUsedAt,
    revokedAt: row.revokedAt,
    createdAt: row.createdAt,
  });
}

export class DrizzleProvisioningRepository implements ProvisioningRepositoryPort {
  public constructor(private readonly dbContext: TenantDatabaseContext) {}

  public async createScimUser(context: TrustedTenantContext, user: ScimUserRecord): Promise<void> {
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
        passwordHash: null,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      });
    });
  }

  public async findUserById(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<ScimUserRecord | null> {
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

  public async findUserByEmailOrExternalId(
    context: TrustedTenantContext,
    email: string,
    externalId?: string | null,
  ): Promise<ScimUserRecord | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const matchCond = externalId
        ? or(eq(usersTable.email, email), eq(usersTable.externalId, externalId))
        : eq(usersTable.email, email);
      const rows = await tx
        .select()
        .from(usersTable)
        .where(and(eq(usersTable.tenantId, context.tenantId), matchCond))
        .limit(1);
      const row = rows[0];
      return row ? mapUserRow(row) : null;
    });
  }

  public async listScimUsers(
    context: TrustedTenantContext,
    params: { filter?: ScimFilterAst | undefined; startIndex: number; count: number },
  ): Promise<{ items: ScimUserRecord[]; totalResults: number }> {
    return this.dbContext.withTenant(context, async (tx) => {
      const baseCond = and(
        eq(usersTable.tenantId, context.tenantId),
        ne(usersTable.status, 'DELETED'),
      );
      const whereClause = params.filter
        ? and(baseCond, compileScimUserFilter(params.filter))
        : baseCond;

      const offset = params.startIndex - 1;
      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(usersTable).where(whereClause),
        params.count === 0
          ? Promise.resolve([])
          : tx
              .select()
              .from(usersTable)
              .where(whereClause)
              .orderBy(asc(usersTable.createdAt), asc(usersTable.id))
              .limit(params.count)
              .offset(offset),
      ]);

      return {
        items: rows.map(mapUserRow),
        totalResults: countRows[0]?.value ?? 0,
      };
    });
  }

  public async updateScimUser(context: TrustedTenantContext, user: ScimUserRecord): Promise<void> {
    context.assertMatchesTenant(user.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(usersTable)
        .set({
          email: user.email,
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
          updatedAt: user.updatedAt,
        })
        .where(and(eq(usersTable.id, user.id), eq(usersTable.tenantId, context.tenantId)));
    });
  }

  public async deleteScimUser(context: TrustedTenantContext, userId: string): Promise<boolean> {
    const now = new Date();
    return this.dbContext.withTenant(context, async (tx) => {
      const updated = await tx
        .update(usersTable)
        .set({
          status: 'DELETED',
          deletedAt: now,
          scimDeactivatedAt: now,
          updatedAt: now,
        })
        .where(and(eq(usersTable.id, userId), eq(usersTable.tenantId, context.tenantId)))
        .returning({ id: usersTable.id });
      return updated.length > 0;
    });
  }

  public async listUserGroupSummaries(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<Array<{ id: string; displayName: string }>> {
    return this.dbContext.withTenant(context, async (tx) => {
      return tx
        .select({ id: groupsTable.id, displayName: groupsTable.displayName })
        .from(groupMembershipsTable)
        .innerJoin(groupsTable, eq(groupMembershipsTable.groupId, groupsTable.id))
        .where(
          and(
            eq(groupMembershipsTable.tenantId, context.tenantId),
            eq(groupMembershipsTable.userId, userId),
          ),
        );
    });
  }

  public async createGroup(
    context: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ): Promise<void> {
    context.assertMatchesTenant(group.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(groupsTable).values({
        id: group.id,
        tenantId: group.tenantId,
        externalId: group.externalId,
        displayName: group.displayName,
        description: group.description,
        source: group.source,
        createdAt: group.createdAt,
        updatedAt: group.updatedAt,
      });

      if (memberIds.length > 0) {
        await tx
          .insert(groupMembershipsTable)
          .values(
            memberIds.map((userId) => ({
              id: generateUuid(),
              tenantId: group.tenantId,
              groupId: group.id,
              userId,
            })),
          )
          .onConflictDoNothing();
      }
    });
  }

  public async findGroupById(
    context: TrustedTenantContext,
    groupId: string,
  ): Promise<ScimGroup | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(groupsTable)
        .where(and(eq(groupsTable.id, groupId), eq(groupsTable.tenantId, context.tenantId)))
        .limit(1);
      const row = rows[0];
      return row ? mapGroupRow(row) : null;
    });
  }

  public async findGroupByDisplayName(
    context: TrustedTenantContext,
    displayName: string,
  ): Promise<ScimGroup | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(groupsTable)
        .where(
          and(eq(groupsTable.displayName, displayName), eq(groupsTable.tenantId, context.tenantId)),
        )
        .limit(1);
      const row = rows[0];
      return row ? mapGroupRow(row) : null;
    });
  }

  public async listGroups(
    context: TrustedTenantContext,
    params: { filter?: ScimFilterAst | undefined; startIndex: number; count: number },
  ): Promise<{ items: ScimGroup[]; totalResults: number }> {
    return this.dbContext.withTenant(context, async (tx) => {
      const baseCond = eq(groupsTable.tenantId, context.tenantId);
      const whereClause = params.filter
        ? and(baseCond, compileScimGroupFilter(params.filter))
        : baseCond;
      const offset = params.startIndex - 1;

      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(groupsTable).where(whereClause),
        params.count === 0
          ? Promise.resolve([])
          : tx
              .select()
              .from(groupsTable)
              .where(whereClause)
              .orderBy(asc(groupsTable.displayName), asc(groupsTable.id))
              .limit(params.count)
              .offset(offset),
      ]);

      return {
        items: rows.map(mapGroupRow),
        totalResults: countRows[0]?.value ?? 0,
      };
    });
  }

  public async updateGroupAndMembers(
    context: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(groupsTable)
        .set({
          displayName: group.displayName,
          externalId: group.externalId,
          description: group.description,
          updatedAt: group.updatedAt,
        })
        .where(and(eq(groupsTable.id, group.id), eq(groupsTable.tenantId, context.tenantId)));

      await tx
        .delete(groupMembershipsTable)
        .where(
          and(
            eq(groupMembershipsTable.tenantId, context.tenantId),
            eq(groupMembershipsTable.groupId, group.id),
          ),
        );

      if (memberIds.length > 0) {
        await tx
          .insert(groupMembershipsTable)
          .values(
            memberIds.map((userId) => ({
              id: generateUuid(),
              tenantId: context.tenantId,
              groupId: group.id,
              userId,
            })),
          )
          .onConflictDoNothing();
      }
    });
  }

  public async deleteGroup(context: TrustedTenantContext, groupId: string): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const deleted = await tx
        .delete(groupsTable)
        .where(and(eq(groupsTable.id, groupId), eq(groupsTable.tenantId, context.tenantId)))
        .returning({ id: groupsTable.id });
      return deleted.length > 0;
    });
  }

  public async listGroupMemberIds(
    context: TrustedTenantContext,
    groupId: string,
  ): Promise<string[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select({ userId: groupMembershipsTable.userId })
        .from(groupMembershipsTable)
        .where(
          and(
            eq(groupMembershipsTable.tenantId, context.tenantId),
            eq(groupMembershipsTable.groupId, groupId),
          ),
        );
      return rows.map((r) => r.userId);
    });
  }

  public async listGroupMembers(
    context: TrustedTenantContext,
    groupId: string,
  ): Promise<Array<{ id: string; displayName: string | null; email: string }>> {
    return this.dbContext.withTenant(context, async (tx) => {
      return tx
        .select({
          id: usersTable.id,
          displayName: usersTable.displayName,
          email: usersTable.email,
        })
        .from(groupMembershipsTable)
        .innerJoin(usersTable, eq(groupMembershipsTable.userId, usersTable.id))
        .where(
          and(
            eq(groupMembershipsTable.tenantId, context.tenantId),
            eq(groupMembershipsTable.groupId, groupId),
          ),
        );
    });
  }

  public async createScimToken(context: TrustedTenantContext, token: ScimToken): Promise<void> {
    context.assertMatchesTenant(token.tenantId);
    await this.dbContext.withTenant(context, async (tx) => {
      await tx.insert(scimTokensTable).values({
        id: token.id,
        tenantId: token.tenantId,
        name: token.name,
        tokenPrefix: token.tokenPrefix,
        tokenHash: token.tokenHash,
        createdBy: token.createdBy,
        expiresAt: token.expiresAt,
        lastUsedAt: token.lastUsedAt,
        revokedAt: token.revokedAt,
        createdAt: token.createdAt,
      });
    });
  }

  public async listScimTokens(context: TrustedTenantContext): Promise<ScimToken[]> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(scimTokensTable)
        .where(eq(scimTokensTable.tenantId, context.tenantId))
        .orderBy(desc(scimTokensTable.createdAt));
      return rows.map(mapTokenRow);
    });
  }

  public async findScimTokenByHashLookup(tokenHash: string): Promise<ScimToken | null> {
    return this.dbContext.withScimTokenLookupScope(async (tx) => {
      const rows = await tx
        .select()
        .from(scimTokensTable)
        .where(eq(scimTokensTable.tokenHash, tokenHash))
        .limit(1);
      const row = rows[0];
      return row ? mapTokenRow(row) : null;
    });
  }

  public async touchScimTokenLastUsed(
    context: TrustedTenantContext,
    tokenId: string,
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .update(scimTokensTable)
        .set({ lastUsedAt: new Date() })
        .where(
          and(eq(scimTokensTable.id, tokenId), eq(scimTokensTable.tenantId, context.tenantId)),
        );
    });
  }

  public async revokeScimToken(context: TrustedTenantContext, tokenId: string): Promise<boolean> {
    return this.dbContext.withTenant(context, async (tx) => {
      const updated = await tx
        .update(scimTokensTable)
        .set({ revokedAt: new Date() })
        .where(and(eq(scimTokensTable.id, tokenId), eq(scimTokensTable.tenantId, context.tenantId)))
        .returning({ id: scimTokensTable.id });
      return updated.length > 0;
    });
  }

  public async findIdempotencyRecord(
    context: TrustedTenantContext,
    key: string,
    method: string,
    path: string,
  ): Promise<{ status: number; body: Record<string, unknown> } | null> {
    return this.dbContext.withTenant(context, async (tx) => {
      const rows = await tx
        .select()
        .from(idempotencyTable)
        .where(
          and(
            eq(idempotencyTable.tenantId, context.tenantId),
            eq(idempotencyTable.idempotencyKey, key),
            eq(idempotencyTable.method, method),
            eq(idempotencyTable.path, path),
          ),
        )
        .limit(1);
      const row = rows[0];
      if (!row || row.expiresAt.getTime() < Date.now()) return null;
      return { status: row.responseStatus, body: row.responseBody };
    });
  }

  public async saveIdempotencyRecord(
    context: TrustedTenantContext,
    record: {
      id: string;
      key: string;
      method: string;
      path: string;
      status: number;
      body: Record<string, unknown>;
      expiresAt: Date;
    },
  ): Promise<void> {
    await this.dbContext.withTenant(context, async (tx) => {
      await tx
        .insert(idempotencyTable)
        .values({
          id: record.id,
          tenantId: context.tenantId,
          idempotencyKey: record.key,
          method: record.method,
          path: record.path,
          responseStatus: record.status,
          responseBody: record.body,
          expiresAt: record.expiresAt,
        })
        .onConflictDoNothing();
    });
  }

  public async recordHistory(entry: ProvisioningHistoryRecord): Promise<void> {
    const ctx = TrustedTenantContext.createTrusted({
      tenantId: entry.tenantId,
      source: 'auth_token',
      correlationId: entry.correlationId ?? entry.id,
    });
    await this.dbContext.withTenant(ctx, async (tx) => {
      await tx.insert(historyTable).values({
        id: entry.id,
        tenantId: entry.tenantId,
        source: entry.source,
        operation: entry.operation,
        resourceType: entry.resourceType,
        resourceId: entry.resourceId ?? null,
        externalId: entry.externalId ?? null,
        status: entry.status,
        errorCode: entry.errorCode ?? null,
        errorMessage: entry.errorMessage ?? null,
        correlationId: entry.correlationId ?? null,
        details: entry.details ?? {},
        occurredAt: entry.occurredAt,
      });
    });
  }

  public async listHistory(
    context: TrustedTenantContext,
    page: number,
    pageSize: number,
  ): Promise<{ items: ProvisioningHistoryRecord[]; totalItems: number }> {
    return this.dbContext.withTenant(context, async (tx) => {
      const offset = (page - 1) * pageSize;
      const cond = eq(historyTable.tenantId, context.tenantId);

      const [countRows, rows] = await Promise.all([
        tx.select({ value: count() }).from(historyTable).where(cond),
        tx
          .select()
          .from(historyTable)
          .where(cond)
          .orderBy(desc(historyTable.occurredAt))
          .limit(pageSize)
          .offset(offset),
      ]);

      return {
        items: rows.map((r) => ({
          id: r.id,
          tenantId: r.tenantId,
          source: r.source as ProvisioningHistoryRecord['source'],
          operation: r.operation,
          resourceType: r.resourceType as ProvisioningHistoryRecord['resourceType'],
          resourceId: r.resourceId,
          externalId: r.externalId,
          status: r.status as ProvisioningHistoryRecord['status'],
          errorCode: r.errorCode,
          errorMessage: r.errorMessage,
          correlationId: r.correlationId,
          details: r.details,
          occurredAt: r.occurredAt,
        })),
        totalItems: countRows[0]?.value ?? 0,
      };
    });
  }
}
