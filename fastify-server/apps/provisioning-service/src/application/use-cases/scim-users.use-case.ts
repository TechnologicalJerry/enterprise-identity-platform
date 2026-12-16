import { generateUuid } from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type {
  ProvisioningRepositoryPort,
  ScimUserRecord,
} from '../../domain/repositories/provisioning.repository.js';
import { ScimProtocolError } from '../../domain/errors/scim.errors.js';
import { parseScimFilter } from '../../domain/services/scim-filter-parser.js';
import {
  applyScimUserPatch,
  type ScimPatchOperation,
} from '../../domain/services/scim-patch-engine.js';
import type {
  ProvisioningAuditBridgePort,
  ProvisioningAuthzBridgePort,
  ProvisioningSessionBridgePort,
} from '../interfaces/provisioning-bridge.port.js';
import { projectScimAttributes, SCIM_SCHEMAS, toScimUserResource } from '../scim/scim-schemas.js';

const ALLOWED_USER_FILTER_ATTRIBUTES = new Set([
  'id',
  'username',
  'externalid',
  'active',
  'emails.value',
  'name.givenname',
  'name.familyname',
  'displayname',
  'meta.lastmodified',
]);

export interface ScimUserPayload {
  readonly userName: string;
  readonly externalId?: string | null | undefined;
  readonly displayName?: string | null | undefined;
  readonly name?:
    | {
        readonly givenName?: string | null | undefined;
        readonly familyName?: string | null | undefined;
        readonly formatted?: string | null | undefined;
      }
    | undefined;
  readonly emails?:
    ReadonlyArray<{ readonly value: string; readonly primary?: boolean | undefined }> | undefined;
  readonly active?: boolean | undefined;
  readonly title?: string | null | undefined;
  readonly 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'?:
    | {
        readonly employeeNumber?: string | null | undefined;
        readonly organization?: string | null | undefined;
        readonly department?: string | null | undefined;
        readonly title?: string | null | undefined;
      }
    | undefined;
}

export class ScimUsersUseCase {
  public constructor(
    private readonly repo: ProvisioningRepositoryPort,
    private readonly authzBridge: ProvisioningAuthzBridgePort,
    private readonly sessionBridge: ProvisioningSessionBridgePort,
    private readonly auditBridge: ProvisioningAuditBridgePort,
    private readonly scimBaseUrl: string,
  ) {}

  private extractEmail(payload: ScimUserPayload): string {
    const primary = payload.emails?.find((e) => e.primary)?.value ?? payload.emails?.[0]?.value;
    const candidate = (primary ?? payload.userName).trim().toLowerCase();
    if (!candidate.includes('@')) {
      throw new ScimProtocolError(
        400,
        'SCIM userName or primary email must be a valid email',
        'invalidValue',
      );
    }
    return candidate;
  }

  private async deactivateSideEffects(
    context: TrustedTenantContext,
    user: ScimUserRecord,
    operation: string,
  ): Promise<void> {
    const revokedCount = await this.sessionBridge.revokeAllUserSessions({
      tenantId: context.tenantId,
      userId: user.id,
      reason: `SCIM ${operation}`,
      correlationId: context.correlationId,
    });
    await this.authzBridge.invalidateUserCache(context.tenantId, user.id);

    await this.auditBridge.record({
      tenantId: context.tenantId,
      actorUserId: user.id,
      eventType: 'USER_DEPROVISIONED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { source: 'SCIM', operation, revokedSessions: revokedCount },
    });
  }

  public async createUser(
    context: TrustedTenantContext,
    payload: ScimUserPayload,
    idempotencyKey?: string,
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const path = '/scim/v2/Users';
    if (idempotencyKey) {
      const cached = await this.repo.findIdempotencyRecord(context, idempotencyKey, 'POST', path);
      if (cached) {
        return cached;
      }
    }

    const email = this.extractEmail(payload);
    const existing = await this.repo.findUserByEmailOrExternalId(
      context,
      email,
      payload.externalId ?? null,
    );
    if (existing) {
      throw new ScimProtocolError(
        409,
        `User with userName '${email}' or externalId '${payload.externalId ?? ''}' already exists`,
        'uniqueness',
      );
    }

    const ent = payload['urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'];
    const now = new Date();
    const isActive = payload.active ?? true;
    const user: ScimUserRecord = {
      id: generateUuid(),
      tenantId: context.tenantId,
      email,
      emailVerified: true,
      displayName: payload.displayName ?? payload.name?.formatted ?? null,
      givenName: payload.name?.givenName ?? null,
      familyName: payload.name?.familyName ?? null,
      externalId: payload.externalId ?? null,
      provisionedSource: 'SCIM',
      scimDeactivatedAt: isActive ? null : now,
      department: ent?.department ?? null,
      jobTitle: ent?.title ?? payload.title ?? null,
      employeeId: ent?.employeeNumber ?? null,
      organization: ent?.organization ?? null,
      status: isActive ? 'ACTIVE' : 'DISABLED',
      createdAt: now,
      updatedAt: now,
    };

    await this.repo.createScimUser(context, user);

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'CREATE',
      resourceType: 'USER',
      resourceId: user.id,
      externalId: user.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      details: { email: user.email, active: isActive },
      occurredAt: now,
    });

    await this.auditBridge.record({
      tenantId: context.tenantId,
      actorUserId: user.id,
      eventType: 'USER_PROVISIONED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { source: 'SCIM', userId: user.id, email: user.email },
    });

    const resource = toScimUserResource(user, [], this.scimBaseUrl);
    if (idempotencyKey) {
      await this.repo.saveIdempotencyRecord(context, {
        id: generateUuid(),
        key: idempotencyKey,
        method: 'POST',
        path,
        status: 201,
        body: resource,
        expiresAt: new Date(Date.now() + 86_400_000),
      });
    }

    return { status: 201, body: resource };
  }

  public async getUser(
    context: TrustedTenantContext,
    userId: string,
    attributes?: string,
    excludedAttributes?: string,
  ): Promise<Record<string, unknown>> {
    const user = await this.repo.findUserById(context, userId);
    if (!user || user.status === 'DELETED') {
      throw new ScimProtocolError(404, `User '${userId}' not found`);
    }
    const groups = await this.repo.listUserGroupSummaries(context, user.id);
    const resource = toScimUserResource(user, groups, this.scimBaseUrl);
    return projectScimAttributes(resource, attributes, excludedAttributes);
  }

  public async listUsers(
    context: TrustedTenantContext,
    query: {
      filter?: string | undefined;
      startIndex: number;
      count: number;
      attributes?: string | undefined;
      excludedAttributes?: string | undefined;
    },
  ) {
    const ast = query.filter
      ? parseScimFilter(query.filter, ALLOWED_USER_FILTER_ATTRIBUTES)
      : undefined;
    const count = Math.min(Math.max(query.count, 0), 100);
    const startIndex = Math.max(query.startIndex, 1);

    const { items, totalResults } = await this.repo.listScimUsers(context, {
      filter: ast,
      startIndex,
      count,
    });

    const resources = await Promise.all(
      items.map(async (u) => {
        const groups = await this.repo.listUserGroupSummaries(context, u.id);
        return projectScimAttributes(
          toScimUserResource(u, groups, this.scimBaseUrl),
          query.attributes,
          query.excludedAttributes,
        );
      }),
    );

    return {
      schemas: [SCIM_SCHEMAS.LIST_RESPONSE],
      totalResults,
      startIndex,
      itemsPerPage: resources.length,
      Resources: resources,
    };
  }

  public async replaceUser(
    context: TrustedTenantContext,
    userId: string,
    payload: ScimUserPayload,
  ): Promise<Record<string, unknown>> {
    const existing = await this.repo.findUserById(context, userId);
    if (!existing || existing.status === 'DELETED') {
      throw new ScimProtocolError(404, `User '${userId}' not found`);
    }

    const ent = payload['urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'];
    const nextActive = payload.active ?? true;
    const wasActive = existing.status === 'ACTIVE';
    const now = new Date();

    const updated: ScimUserRecord = {
      ...existing,
      email: this.extractEmail(payload),
      displayName: payload.displayName ?? payload.name?.formatted ?? null,
      givenName: payload.name?.givenName ?? null,
      familyName: payload.name?.familyName ?? null,
      externalId: payload.externalId ?? null,
      provisionedSource: 'SCIM',
      scimDeactivatedAt: nextActive ? null : (existing.scimDeactivatedAt ?? now),
      department: ent?.department ?? null,
      jobTitle: ent?.title ?? payload.title ?? null,
      employeeId: ent?.employeeNumber ?? null,
      organization: ent?.organization ?? null,
      status: nextActive ? 'ACTIVE' : 'DISABLED',
      updatedAt: now,
    };

    await this.repo.updateScimUser(context, updated);
    if (wasActive && !nextActive) {
      await this.deactivateSideEffects(context, updated, 'PUT_DEACTIVATE');
    }

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'REPLACE',
      resourceType: 'USER',
      resourceId: updated.id,
      externalId: updated.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      occurredAt: now,
    });

    const groups = await this.repo.listUserGroupSummaries(context, updated.id);
    return toScimUserResource(updated, groups, this.scimBaseUrl);
  }

  public async patchUser(
    context: TrustedTenantContext,
    userId: string,
    operations: readonly ScimPatchOperation[],
  ): Promise<Record<string, unknown>> {
    const existing = await this.repo.findUserById(context, userId);
    if (!existing || existing.status === 'DELETED') {
      throw new ScimProtocolError(404, `User '${userId}' not found`);
    }

    const patched = applyScimUserPatch(
      {
        userName: existing.email,
        externalId: existing.externalId,
        active: existing.status === 'ACTIVE',
        displayName: existing.displayName,
        givenName: existing.givenName,
        familyName: existing.familyName,
        department: existing.department,
        jobTitle: existing.jobTitle,
        employeeId: existing.employeeId,
        organization: existing.organization,
      },
      operations,
    );

    const now = new Date();
    const wasActive = existing.status === 'ACTIVE';
    const updated: ScimUserRecord = {
      ...existing,
      email: patched.userName,
      externalId: patched.externalId,
      displayName: patched.displayName,
      givenName: patched.givenName,
      familyName: patched.familyName,
      department: patched.department,
      jobTitle: patched.jobTitle,
      employeeId: patched.employeeId,
      organization: patched.organization,
      provisionedSource: 'SCIM',
      status: patched.active ? 'ACTIVE' : 'DISABLED',
      scimDeactivatedAt: patched.active ? null : (existing.scimDeactivatedAt ?? now),
      updatedAt: now,
    };

    await this.repo.updateScimUser(context, updated);
    if (wasActive && !patched.active) {
      await this.deactivateSideEffects(context, updated, 'PATCH_DEACTIVATE');
    }

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'PATCH',
      resourceType: 'USER',
      resourceId: updated.id,
      externalId: updated.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      details: { active: patched.active },
      occurredAt: now,
    });

    const groups = await this.repo.listUserGroupSummaries(context, updated.id);
    return toScimUserResource(updated, groups, this.scimBaseUrl);
  }

  public async deleteUser(context: TrustedTenantContext, userId: string): Promise<void> {
    const existing = await this.repo.findUserById(context, userId);
    if (!existing || existing.status === 'DELETED') {
      throw new ScimProtocolError(404, `User '${userId}' not found`);
    }

    await this.repo.deleteScimUser(context, userId);
    await this.deactivateSideEffects(context, existing, 'DELETE');

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'DELETE',
      resourceType: 'USER',
      resourceId: userId,
      externalId: existing.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      occurredAt: new Date(),
    });
  }
}
