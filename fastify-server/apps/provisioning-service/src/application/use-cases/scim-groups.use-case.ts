import { generateUuid } from '@eip/security';
import type { TrustedTenantContext } from '@eip/tenant-context';
import { ScimGroup } from '../../domain/entities/scim-group.entity.js';
import { ScimProtocolError } from '../../domain/errors/scim.errors.js';
import type { ProvisioningRepositoryPort } from '../../domain/repositories/provisioning.repository.js';
import { parseScimFilter } from '../../domain/services/scim-filter-parser.js';
import {
  applyScimGroupPatch,
  type ScimPatchOperation,
} from '../../domain/services/scim-patch-engine.js';
import type { ProvisioningAuthzBridgePort } from '../interfaces/provisioning-bridge.port.js';
import { projectScimAttributes, SCIM_SCHEMAS, toScimGroupResource } from '../scim/scim-schemas.js';

const ALLOWED_GROUP_FILTER_ATTRIBUTES = new Set([
  'id',
  'displayname',
  'externalid',
  'meta.lastmodified',
]);

export interface ScimGroupPayload {
  readonly displayName: string;
  readonly externalId?: string | null | undefined;
  readonly members?: ReadonlyArray<{ readonly value: string }> | undefined;
}

export class ScimGroupsUseCase {
  public constructor(
    private readonly repo: ProvisioningRepositoryPort,
    private readonly authzBridge: ProvisioningAuthzBridgePort,
    private readonly scimBaseUrl: string,
  ) {}

  private async reconcileAffectedUsers(
    context: TrustedTenantContext,
    userIds: Iterable<string>,
  ): Promise<void> {
    const uniqueUsers = [...new Set(userIds)];
    for (const userId of uniqueUsers) {
      const userGroups = await this.repo.listUserGroupSummaries(context, userId);
      await this.authzBridge.reconcileUserRolesFromScimGroups({
        tenantId: context.tenantId,
        userId,
        groupIdentifiers: userGroups.map((g) => g.displayName),
        internalGroupIds: userGroups.map((g) => g.id),
        correlationId: context.correlationId,
      });
    }
  }

  public async createGroup(
    context: TrustedTenantContext,
    payload: ScimGroupPayload,
  ): Promise<Record<string, unknown>> {
    const displayName = payload.displayName.trim();
    const existing = await this.repo.findGroupByDisplayName(context, displayName);
    if (existing) {
      throw new ScimProtocolError(409, `Group '${displayName}' already exists`, 'uniqueness');
    }

    const memberIds = [...new Set((payload.members ?? []).map((m) => m.value))];
    const group = ScimGroup.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      externalId: payload.externalId ?? null,
      displayName,
      source: 'SCIM',
    });

    await this.repo.createGroup(context, group, memberIds);
    await this.reconcileAffectedUsers(context, memberIds);

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'CREATE',
      resourceType: 'GROUP',
      resourceId: group.id,
      externalId: group.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      details: { displayName, memberCount: memberIds.length },
      occurredAt: new Date(),
    });

    const members = await this.repo.listGroupMembers(context, group.id);
    return toScimGroupResource(group, members, this.scimBaseUrl);
  }

  public async getGroup(
    context: TrustedTenantContext,
    groupId: string,
    attributes?: string,
    excludedAttributes?: string,
  ): Promise<Record<string, unknown>> {
    const group = await this.repo.findGroupById(context, groupId);
    if (!group) {
      throw new ScimProtocolError(404, `Group '${groupId}' not found`);
    }
    const members = await this.repo.listGroupMembers(context, group.id);
    return projectScimAttributes(
      toScimGroupResource(group, members, this.scimBaseUrl),
      attributes,
      excludedAttributes,
    );
  }

  public async listGroups(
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
      ? parseScimFilter(query.filter, ALLOWED_GROUP_FILTER_ATTRIBUTES)
      : undefined;
    const count = Math.min(Math.max(query.count, 0), 100);
    const startIndex = Math.max(query.startIndex, 1);

    const { items, totalResults } = await this.repo.listGroups(context, {
      filter: ast,
      startIndex,
      count,
    });

    const resources = await Promise.all(
      items.map(async (g) => {
        const members = await this.repo.listGroupMembers(context, g.id);
        return projectScimAttributes(
          toScimGroupResource(g, members, this.scimBaseUrl),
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

  public async replaceGroup(
    context: TrustedTenantContext,
    groupId: string,
    payload: ScimGroupPayload,
  ): Promise<Record<string, unknown>> {
    const group = await this.repo.findGroupById(context, groupId);
    if (!group) {
      throw new ScimProtocolError(404, `Group '${groupId}' not found`);
    }

    const previousMembers = await this.repo.listGroupMemberIds(context, group.id);
    const nextMembers = [...new Set((payload.members ?? []).map((m) => m.value))];
    group.update({
      displayName: payload.displayName,
      externalId: payload.externalId ?? null,
    });

    await this.repo.updateGroupAndMembers(context, group, nextMembers);
    await this.reconcileAffectedUsers(context, [...previousMembers, ...nextMembers]);

    const members = await this.repo.listGroupMembers(context, group.id);
    return toScimGroupResource(group, members, this.scimBaseUrl);
  }

  public async patchGroup(
    context: TrustedTenantContext,
    groupId: string,
    operations: readonly ScimPatchOperation[],
  ): Promise<Record<string, unknown>> {
    const group = await this.repo.findGroupById(context, groupId);
    if (!group) {
      throw new ScimProtocolError(404, `Group '${groupId}' not found`);
    }

    const previousMembers = await this.repo.listGroupMemberIds(context, group.id);
    const patched = applyScimGroupPatch(
      {
        displayName: group.displayName,
        externalId: group.externalId,
        memberIds: previousMembers,
      },
      operations,
    );

    group.update({
      displayName: patched.displayName,
      externalId: patched.externalId,
    });

    await this.repo.updateGroupAndMembers(context, group, patched.memberIds);
    await this.reconcileAffectedUsers(context, [...previousMembers, ...patched.memberIds]);

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'PATCH',
      resourceType: 'GROUP',
      resourceId: group.id,
      externalId: group.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      details: { memberCount: patched.memberIds.length },
      occurredAt: new Date(),
    });

    const members = await this.repo.listGroupMembers(context, group.id);
    return toScimGroupResource(group, members, this.scimBaseUrl);
  }

  public async deleteGroup(context: TrustedTenantContext, groupId: string): Promise<void> {
    const group = await this.repo.findGroupById(context, groupId);
    if (!group) {
      throw new ScimProtocolError(404, `Group '${groupId}' not found`);
    }

    const previousMembers = await this.repo.listGroupMemberIds(context, groupId);
    await this.repo.deleteGroup(context, groupId);
    await this.reconcileAffectedUsers(context, previousMembers);

    await this.repo.recordHistory({
      id: generateUuid(),
      tenantId: context.tenantId,
      source: 'SCIM',
      operation: 'DELETE',
      resourceType: 'GROUP',
      resourceId: groupId,
      externalId: group.externalId,
      status: 'SUCCESS',
      correlationId: context.correlationId,
      occurredAt: new Date(),
    });
  }
}
