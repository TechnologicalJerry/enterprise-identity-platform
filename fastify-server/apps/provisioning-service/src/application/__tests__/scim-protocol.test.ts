import { sha256Hex } from '@eip/security';
import { TrustedTenantContext } from '@eip/tenant-context';
import { describe, expect, it } from 'vitest';
import type { ScimGroup } from '../../domain/entities/scim-group.entity.js';
import type { ScimToken } from '../../domain/entities/scim-token.entity.js';
import type {
  ProvisioningHistoryRecord,
  ProvisioningRepositoryPort,
  ScimUserRecord,
} from '../../domain/repositories/provisioning.repository.js';
import { parseScimFilter } from '../../domain/services/scim-filter-parser.js';
import {
  applyScimGroupPatch,
  applyScimUserPatch,
} from '../../domain/services/scim-patch-engine.js';
import { ManageScimTokensUseCase } from '../use-cases/manage-scim-tokens.use-case.js';
import { ScimGroupsUseCase } from '../use-cases/scim-groups.use-case.js';
import { ScimUsersUseCase } from '../use-cases/scim-users.use-case.js';

class InMemoryProvisioningRepo implements ProvisioningRepositoryPort {
  public readonly users = new Map<string, ScimUserRecord>();
  public readonly groups = new Map<string, ScimGroup>();
  public readonly groupMembers = new Map<string, Set<string>>();
  public readonly tokens = new Map<string, ScimToken>();
  public readonly idempotency = new Map<
    string,
    { status: number; body: Record<string, unknown> }
  >();
  public readonly history: ProvisioningHistoryRecord[] = [];

  public async createScimUser(_ctx: TrustedTenantContext, u: ScimUserRecord) {
    this.users.set(u.id, u);
  }
  public async findUserById(ctx: TrustedTenantContext, id: string) {
    const u = this.users.get(id);
    return u && u.tenantId === ctx.tenantId ? u : null;
  }
  public async findUserByEmailOrExternalId(
    ctx: TrustedTenantContext,
    email: string,
    externalId?: string | null,
  ) {
    for (const u of this.users.values()) {
      if (
        u.tenantId === ctx.tenantId &&
        (u.email === email || (externalId && u.externalId === externalId))
      ) {
        return u;
      }
    }
    return null;
  }
  public async listScimUsers(ctx: TrustedTenantContext) {
    const items = [...this.users.values()].filter(
      (u) => u.tenantId === ctx.tenantId && u.status !== 'DELETED',
    );
    return { items, totalResults: items.length };
  }
  public async updateScimUser(_ctx: TrustedTenantContext, u: ScimUserRecord) {
    this.users.set(u.id, u);
  }
  public async deleteScimUser(_ctx: TrustedTenantContext, id: string) {
    const u = this.users.get(id);
    if (!u) return false;
    this.users.set(id, { ...u, status: 'DELETED', scimDeactivatedAt: new Date() });
    return true;
  }
  public async listUserGroupSummaries(_ctx: TrustedTenantContext, userId: string) {
    const out: Array<{ id: string; displayName: string }> = [];
    for (const [gid, members] of this.groupMembers.entries()) {
      if (members.has(userId)) {
        const g = this.groups.get(gid);
        if (g) out.push({ id: g.id, displayName: g.displayName });
      }
    }
    return out;
  }
  public async createGroup(
    _ctx: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ) {
    this.groups.set(group.id, group);
    this.groupMembers.set(group.id, new Set(memberIds));
  }
  public async findGroupById(_ctx: TrustedTenantContext, id: string) {
    return this.groups.get(id) ?? null;
  }
  public async findGroupByDisplayName(ctx: TrustedTenantContext, name: string) {
    for (const g of this.groups.values()) {
      if (g.tenantId === ctx.tenantId && g.displayName === name) return g;
    }
    return null;
  }
  public async listGroups(ctx: TrustedTenantContext) {
    const items = [...this.groups.values()].filter((g) => g.tenantId === ctx.tenantId);
    return { items, totalResults: items.length };
  }
  public async updateGroupAndMembers(
    _ctx: TrustedTenantContext,
    group: ScimGroup,
    memberIds: readonly string[],
  ) {
    this.groups.set(group.id, group);
    this.groupMembers.set(group.id, new Set(memberIds));
  }
  public async deleteGroup(_ctx: TrustedTenantContext, id: string) {
    this.groupMembers.delete(id);
    return this.groups.delete(id);
  }
  public async listGroupMemberIds(_ctx: TrustedTenantContext, id: string) {
    return [...(this.groupMembers.get(id) ?? [])];
  }
  public async listGroupMembers(_ctx: TrustedTenantContext, id: string) {
    const ids = [...(this.groupMembers.get(id) ?? [])];
    return ids
      .map((uid) => this.users.get(uid))
      .filter((u): u is ScimUserRecord => Boolean(u))
      .map((u) => ({ id: u.id, displayName: u.displayName, email: u.email }));
  }
  public async createScimToken(_ctx: TrustedTenantContext, token: ScimToken) {
    this.tokens.set(token.id, token);
  }
  public async listScimTokens(ctx: TrustedTenantContext) {
    return [...this.tokens.values()].filter((t) => t.tenantId === ctx.tenantId);
  }
  public async findScimTokenByHashLookup(hash: string) {
    for (const t of this.tokens.values()) {
      if (t.tokenHash === hash) return t;
    }
    return null;
  }
  public async touchScimTokenLastUsed() {}
  public async revokeScimToken(_ctx: TrustedTenantContext, id: string) {
    const t = this.tokens.get(id);
    if (!t) return false;
    (t as unknown as { props: { revokedAt: Date } }).props.revokedAt = new Date();
    return true;
  }
  public async findIdempotencyRecord(
    ctx: TrustedTenantContext,
    key: string,
    method: string,
    path: string,
  ) {
    return this.idempotency.get(`${ctx.tenantId}:${key}:${method}:${path}`) ?? null;
  }
  public async saveIdempotencyRecord(
    ctx: TrustedTenantContext,
    record: {
      key: string;
      method: string;
      path: string;
      status: number;
      body: Record<string, unknown>;
    },
  ) {
    this.idempotency.set(`${ctx.tenantId}:${record.key}:${record.method}:${record.path}`, {
      status: record.status,
      body: record.body,
    });
  }
  public async recordHistory(entry: ProvisioningHistoryRecord) {
    this.history.push(entry);
  }
  public async listHistory(ctx: TrustedTenantContext) {
    const items = this.history.filter((h) => h.tenantId === ctx.tenantId);
    return { items, totalItems: items.length };
  }
}

describe('SCIM 2.0 Filter Parser, PATCH Engine, Tokens & Deprovisioning', () => {
  const tenantId = '11111111-1111-4111-8111-111111111111';
  const ctx = TrustedTenantContext.createTrusted({
    tenantId,
    source: 'auth_token',
    correlationId: 'corr-scim',
  });

  it('parses valid SCIM filters and rejects unsupported attributes', () => {
    const allowed = new Set(['username', 'active', 'externalid']);
    const ast = parseScimFilter(
      '(userName sw "alice" and active eq true) or not (externalId pr)',
      allowed,
    );
    expect(ast.type).toBe('logical');

    expect(() => parseScimFilter('passwordHash eq "123"', allowed)).toThrow(
      /Unsupported filter attribute/,
    );
  });

  it('applies atomic SCIM User & Group PATCH operations and rejects invalid paths', () => {
    const patched = applyScimUserPatch(
      {
        userName: 'alice@acme.com',
        externalId: 'ext-1',
        active: true,
        displayName: 'Alice',
        givenName: 'Alice',
        familyName: 'Smith',
        department: null,
        jobTitle: null,
        employeeId: null,
        organization: null,
      },
      [
        { op: 'replace', path: 'active', value: false },
        {
          op: 'add',
          path: 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department',
          value: 'Security',
        },
      ],
    );
    expect(patched.active).toBe(false);
    expect(patched.department).toBe('Security');

    expect(() =>
      applyScimUserPatch(patched, [{ op: 'replace', path: 'id', value: 'new-id' }]),
    ).toThrow(/immutable/);

    const groupPatched = applyScimGroupPatch(
      { displayName: 'Engineers', externalId: null, memberIds: ['u1', 'u2'] },
      [
        { op: 'add', path: 'members', value: [{ value: 'u3' }] },
        { op: 'remove', path: 'members[value eq "u1"]' },
      ],
    );
    expect(groupPatched.memberIds).toEqual(['u2', 'u3']);
  });

  it('authenticates SCIM tokens, enforces idempotency, revokes sessions on deactivation, and syncs groups', async () => {
    const repo = new InMemoryProvisioningRepo();
    const revokedSessionsFor: string[] = [];
    const invalidatedCacheFor: string[] = [];
    const reconciledUsers: string[] = [];

    const tokenUseCase = new ManageScimTokensUseCase(repo, { async record() {} });
    const createdToken = await tokenUseCase.createToken(ctx, { name: 'Entra SCIM' });
    expect(createdToken.plainTextToken.startsWith('eip_scim_')).toBe(true);
    expect(repo.tokens.get(createdToken.id)?.tokenHash).toBe(
      sha256Hex(createdToken.plainTextToken),
    );

    const authedCtx = await tokenUseCase.authenticateBearerToken(
      createdToken.plainTextToken,
      'corr-1',
    );
    expect(authedCtx.tenantId).toBe(tenantId);

    const scimUsers = new ScimUsersUseCase(
      repo,
      {
        async reconcileUserRolesFromScimGroups() {},
        async invalidateUserCache(_t, u) {
          invalidatedCacheFor.push(u);
        },
      },
      {
        async revokeAllUserSessions(p) {
          revokedSessionsFor.push(p.userId);
          return 2;
        },
      },
      { async record() {} },
      'https://auth.example.com/scim/v2',
    );

    const created1 = await scimUsers.createUser(
      ctx,
      { userName: 'alice@acme.com', externalId: 'ext-alice', displayName: 'Alice' },
      'idem-1',
    );
    const created2 = await scimUsers.createUser(
      ctx,
      { userName: 'alice@acme.com', externalId: 'ext-alice', displayName: 'Alice' },
      'idem-1',
    );
    expect(created2.body['id']).toBe(created1.body['id']);

    const userId = created1.body['id'] as string;
    const scimGroups = new ScimGroupsUseCase(
      repo,
      {
        async reconcileUserRolesFromScimGroups(p) {
          reconciledUsers.push(p.userId);
        },
        async invalidateUserCache() {},
      },
      'https://auth.example.com/scim/v2',
    );

    const groupRes = await scimGroups.createGroup(ctx, {
      displayName: 'Security-Team',
      members: [{ value: userId }],
    });
    expect(groupRes['displayName']).toBe('Security-Team');
    expect(reconciledUsers).toEqual([userId]);

    // Deactivate user via SCIM PATCH -> revokes sessions, clears cache, sets scimDeactivatedAt
    const patched = await scimUsers.patchUser(ctx, userId, [
      { op: 'replace', path: 'active', value: false },
    ]);
    expect(patched['active']).toBe(false);
    expect(revokedSessionsFor).toEqual([userId]);
    expect(invalidatedCacheFor).toEqual([userId]);
    expect(repo.users.get(userId)?.scimDeactivatedAt).not.toBeNull();

    // Revoking token immediately blocks further authentication
    await tokenUseCase.revokeToken(ctx, createdToken.id);
    await expect(
      tokenUseCase.authenticateBearerToken(createdToken.plainTextToken, 'corr-2'),
    ).rejects.toThrow(/Invalid, expired, or revoked/);
  });
});
