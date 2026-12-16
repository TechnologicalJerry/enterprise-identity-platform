import type { AuthAuditEventType } from '@eip/event-contracts';

export interface ProvisioningAuthzBridgePort {
  reconcileUserRolesFromScimGroups(params: {
    tenantId: string;
    userId: string;
    groupIdentifiers: string[];
    internalGroupIds: string[];
    correlationId: string;
  }): Promise<void>;
  invalidateUserCache(tenantId: string, userId: string): Promise<void>;
}

export interface ProvisioningSessionBridgePort {
  revokeAllUserSessions(params: {
    tenantId: string;
    userId: string;
    reason: string;
    correlationId: string;
  }): Promise<number>;
}

export interface ProvisioningAuditBridgePort {
  record(event: {
    tenantId: string;
    actorUserId?: string | null | undefined;
    eventType: AuthAuditEventType;
    outcome: 'SUCCESS' | 'FAILURE';
    correlationId: string;
    details?: Record<string, unknown> | undefined;
  }): Promise<void>;
}
