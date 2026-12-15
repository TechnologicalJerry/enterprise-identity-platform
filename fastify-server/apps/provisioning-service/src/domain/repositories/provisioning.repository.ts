import type { TrustedTenantContext } from '@eip/tenant-context';
import type { ScimGroup } from '../entities/scim-group.entity.js';
import type { ScimToken } from '../entities/scim-token.entity.js';
import type { ScimFilterAst } from '../services/scim-filter-parser.js';

export interface ScimUserRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName: string | null;
  readonly givenName: string | null;
  readonly familyName: string | null;
  readonly externalId: string | null;
  readonly provisionedSource: 'MANUAL' | 'JIT' | 'SCIM';
  readonly scimDeactivatedAt: Date | null;
  readonly department: string | null;
  readonly jobTitle: string | null;
  readonly employeeId: string | null;
  readonly organization: string | null;
  readonly status: 'ACTIVE' | 'DISABLED' | 'PENDING' | 'DELETED';
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface ProvisioningHistoryRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly source: 'SCIM' | 'JIT' | 'MANUAL';
  readonly operation: string;
  readonly resourceType: 'USER' | 'GROUP' | 'TOKEN';
  readonly resourceId?: string | null | undefined;
  readonly externalId?: string | null | undefined;
  readonly status: 'SUCCESS' | 'FAILED' | 'RETRYABLE';
  readonly errorCode?: string | null | undefined;
  readonly errorMessage?: string | null | undefined;
  readonly correlationId?: string | null | undefined;
  readonly details?: Record<string, unknown> | undefined;
  readonly occurredAt: Date;
}

export interface ProvisioningRepositoryPort {
  // SCIM Users
  createScimUser(context: TrustedTenantContext, user: ScimUserRecord): Promise<void>;
  findUserById(context: TrustedTenantContext, userId: string): Promise<ScimUserRecord | null>;
  findUserByEmailOrExternalId(
    context: TrustedTenantContext,
    email: string,
    externalId?: string | null,
  ): Promise<ScimUserRecord | null>;
  listScimUsers(
    context: TrustedTenantContext,
    params: { filter?: ScimFilterAst | undefined; startIndex: number; count: number },
  ): Promise<{ items: ScimUserRecord[]; totalResults: number }>;
  updateScimUser(context: TrustedTenantContext, user: ScimUserRecord): Promise<void>;
  deleteScimUser(context: TrustedTenantContext, userId: string): Promise<boolean>;
  listUserGroupSummaries(
    context: TrustedTenantContext,
    userId: string,
  ): Promise<Array<{ id: string; displayName: string }>>;

  // SCIM Groups & Memberships
  createGroup(
    context: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ): Promise<void>;
  findGroupById(context: TrustedTenantContext, groupId: string): Promise<ScimGroup | null>;
  findGroupByDisplayName(
    context: TrustedTenantContext,
    displayName: string,
  ): Promise<ScimGroup | null>;
  listGroups(
    context: TrustedTenantContext,
    params: { filter?: ScimFilterAst | undefined; startIndex: number; count: number },
  ): Promise<{ items: ScimGroup[]; totalResults: number }>;
  updateGroupAndMembers(
    context: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ): Promise<void>;
  deleteGroup(context: TrustedTenantContext, groupId: string): Promise<boolean>;
  listGroupMemberIds(context: TrustedTenantContext, groupId: string): Promise<string[]>;
  listGroupMembers(
    context: TrustedTenantContext,
    groupId: string,
  ): Promise<Array<{ id: string; displayName: string | null; email: string }>>;

  // SCIM Tokens
  createScimToken(context: TrustedTenantContext, token: ScimToken): Promise<void>;
  listScimTokens(context: TrustedTenantContext): Promise<ScimToken[]>;
  findScimTokenByHashLookup(tokenHash: string): Promise<ScimToken | null>;
  touchScimTokenLastUsed(context: TrustedTenantContext, tokenId: string): Promise<void>;
  revokeScimToken(context: TrustedTenantContext, tokenId: string): Promise<boolean>;

  // Idempotency & History
  findIdempotencyRecord(
    context: TrustedTenantContext,
    key: string,
    method: string,
    path: string,
  ): Promise<{ status: number; body: Record<string, unknown> } | null>;
  saveIdempotencyRecord(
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
  ): Promise<void>;
  recordHistory(entry: ProvisioningHistoryRecord): Promise<void>;
  listHistory(
    context: TrustedTenantContext,
    page: number,
    pageSize: number,
  ): Promise<{ items: ProvisioningHistoryRecord[]; totalItems: number }>;
}
