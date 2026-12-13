import { AUTH_AUDIT_EVENT_TYPES } from '@eip/event-contracts';
import { generateUuid } from '@eip/security';
import { ForbiddenError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import { ExternalIdentity } from '../../domain/entities/external-identity.entity.js';
import { User } from '../../domain/entities/user.entity.js';
import type { AuthAuditRepositoryPort } from '../../domain/repositories/audit-event.repository.js';
import type { UserRepositoryPort } from '../../domain/repositories/user.repository.js';
import type { AuthTokenResultDto } from '../dto/identity.dto.js';
import type { TenantPolicyReaderPort } from '../interfaces/tenant-policy-reader.port.js';
import type { SessionIssuanceService } from '../services/session-issuance.service.js';

export interface JitMappedAttributes {
  readonly externalId?: string | undefined;
  readonly email?: string | undefined;
  readonly givenName?: string | undefined;
  readonly familyName?: string | undefined;
  readonly displayName?: string | undefined;
  readonly department?: string | undefined;
  readonly jobTitle?: string | undefined;
  readonly employeeId?: string | undefined;
  readonly organization?: string | undefined;
  readonly groups?: string[] | undefined;
}

export interface JitAuthorizationBridgePort {
  mapExternalAttributes(params: {
    tenantId: string;
    providerId: string;
    rawAttributes: Record<string, unknown>;
    correlationId: string;
  }): Promise<JitMappedAttributes>;
  reconcileUserRolesFromGroups(params: {
    tenantId: string;
    userId: string;
    providerId: string;
    externalGroupIdentifiers?: readonly string[] | undefined;
    assignDefaultRegularUserIfNew: boolean;
    correlationId: string;
  }): Promise<void>;
}

export interface FederatedLoginInput {
  readonly tenantId: string;
  readonly providerId: string;
  readonly protocol: 'OIDC' | 'SAML';
  readonly providerSubject: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName?: string | null | undefined;
  readonly givenName?: string | null | undefined;
  readonly familyName?: string | null | undefined;
  readonly mfaVerified: boolean;
  readonly attributes: Record<string, unknown>;
  readonly correlationId: string;
  readonly ipAddress?: string | null | undefined;
  readonly userAgent?: string | null | undefined;
}

export class CompleteFederatedLoginUseCase {
  public constructor(
    private readonly tenantPolicyReader: TenantPolicyReaderPort,
    private readonly userRepository: UserRepositoryPort,
    private readonly sessionIssuance: SessionIssuanceService,
    private readonly auditRepository: AuthAuditRepositoryPort,
    private readonly jitAuthzBridge?: JitAuthorizationBridgePort | undefined,
  ) {}

  public async execute(input: FederatedLoginInput): Promise<AuthTokenResultDto> {
    const policy = await this.tenantPolicyReader.getTenantPolicy(input.tenantId);
    if (!policy || policy.status !== 'ACTIVE') {
      throw new ForbiddenError('Tenant is not active');
    }

    if (!policy.allowedAuthMethods.includes(input.protocol)) {
      await this.recordFailure(input, 'protocol_disabled_by_tenant_policy');
      throw new ForbiddenError(`${input.protocol} authentication is disabled for this tenant`);
    }

    if (policy.requireMfa && !input.mfaVerified) {
      await this.recordFailure(input, 'mfa_required_by_tenant_policy');
      throw new ForbiddenError('MFA verification from the identity provider is required');
    }

    const mapped = this.jitAuthzBridge
      ? await this.jitAuthzBridge.mapExternalAttributes({
          tenantId: input.tenantId,
          providerId: input.providerId,
          rawAttributes: input.attributes,
          correlationId: input.correlationId,
        })
      : {};

    const resolvedEmail = mapped.email ?? input.email;
    const resolvedDisplayName = mapped.displayName ?? input.displayName;
    const resolvedGivenName = mapped.givenName ?? input.givenName;
    const resolvedFamilyName = mapped.familyName ?? input.familyName;

    const rawGroups = input.attributes['groups'];
    const externalGroups: string[] | undefined =
      mapped.groups !== undefined
        ? mapped.groups
        : Array.isArray(rawGroups)
          ? rawGroups.filter((g): g is string => typeof g === 'string' && g.trim().length > 0)
          : undefined;

    const context = TrustedTenantContext.createTrusted({
      tenantId: input.tenantId,
      source: 'auth_token',
      correlationId: input.correlationId,
    });

    const normalizedEmail = User.normalizeEmail(resolvedEmail);
    const existingLink = await this.userRepository.findExternalIdentityBySubject(
      context,
      input.providerId,
      input.providerSubject,
    );

    let user: User;
    let isNewUser = false;

    if (existingLink) {
      const linkedUser = await this.userRepository.findById(context, existingLink.userId);
      if (!linkedUser) {
        await this.recordFailure(input, 'orphaned_external_identity');
        throw new ForbiddenError('Linked user record not found');
      }
      if (linkedUser.isScimDeactivated() || linkedUser.status !== 'ACTIVE') {
        await this.recordFailure(
          input,
          linkedUser.isScimDeactivated()
            ? 'scim_deactivated_user_cannot_jit_reactivate'
            : `user_status_${linkedUser.status.toLowerCase()}`,
          linkedUser.id,
        );
        linkedUser.assertCanAuthenticate();
      }

      linkedUser.updateProfile({
        displayName: resolvedDisplayName ?? linkedUser.displayName,
        givenName: resolvedGivenName ?? linkedUser.givenName,
        familyName: resolvedFamilyName ?? linkedUser.familyName,
        externalId: mapped.externalId ?? linkedUser.externalId,
        department: mapped.department ?? linkedUser.department,
        jobTitle: mapped.jobTitle ?? linkedUser.jobTitle,
        employeeId: mapped.employeeId ?? linkedUser.employeeId,
        organization: mapped.organization ?? linkedUser.organization,
        emailVerified: linkedUser.emailVerified || input.emailVerified,
      });
      linkedUser.recordLogin();
      await this.userRepository.update(context, linkedUser);

      existingLink.recordAuthentication({
        email: normalizedEmail,
        attributes: input.attributes,
      });
      await this.userRepository.updateExternalIdentity(context, existingLink);
      user = linkedUser;
    } else {
      const existingByEmail = await this.userRepository.findByEmail(context, normalizedEmail);

      if (existingByEmail) {
        if (!input.emailVerified) {
          await this.recordFailure(input, 'unverified_email_link_rejected', existingByEmail.id);
          throw new ForbiddenError(
            'Cannot link external identity to an existing user without a verified email claim',
          );
        }
        if (existingByEmail.isScimDeactivated() || existingByEmail.status !== 'ACTIVE') {
          await this.recordFailure(
            input,
            existingByEmail.isScimDeactivated()
              ? 'scim_deactivated_user_cannot_jit_reactivate'
              : `user_status_${existingByEmail.status.toLowerCase()}`,
            existingByEmail.id,
          );
          existingByEmail.assertCanAuthenticate();
        }

        existingByEmail.updateProfile({
          displayName: resolvedDisplayName ?? existingByEmail.displayName,
          givenName: resolvedGivenName ?? existingByEmail.givenName,
          familyName: resolvedFamilyName ?? existingByEmail.familyName,
          externalId: mapped.externalId ?? existingByEmail.externalId,
          department: mapped.department ?? existingByEmail.department,
          jobTitle: mapped.jobTitle ?? existingByEmail.jobTitle,
          employeeId: mapped.employeeId ?? existingByEmail.employeeId,
          organization: mapped.organization ?? existingByEmail.organization,
          emailVerified: true,
        });
        existingByEmail.recordLogin();
        await this.userRepository.update(context, existingByEmail);

        const link = ExternalIdentity.create({
          id: generateUuid(),
          tenantId: input.tenantId,
          userId: existingByEmail.id,
          providerId: input.providerId,
          providerSubject: input.providerSubject,
          email: normalizedEmail,
          attributes: input.attributes,
        });
        await this.userRepository.createExternalIdentity(context, link);

        await this.auditRepository.record({
          id: generateUuid(),
          tenantId: input.tenantId,
          actorUserId: existingByEmail.id,
          eventType: AUTH_AUDIT_EVENT_TYPES.USER_LINKED,
          outcome: 'SUCCESS',
          correlationId: input.correlationId,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          details: { providerId: input.providerId, mode: 'reconciled_by_verified_email' },
        });
        user = existingByEmail;
      } else {
        if (!policy.jitProvisioningEnabled) {
          await this.recordFailure(input, 'jit_provisioning_disabled');
          throw new ForbiddenError('Just-in-time user provisioning is disabled for this tenant');
        }

        const newUser = User.create({
          id: generateUuid(),
          tenantId: input.tenantId,
          email: normalizedEmail,
          emailVerified: input.emailVerified,
          displayName: resolvedDisplayName ?? null,
          givenName: resolvedGivenName ?? null,
          familyName: resolvedFamilyName ?? null,
          externalId: mapped.externalId ?? null,
          provisionedSource: 'JIT',
          department: mapped.department ?? null,
          jobTitle: mapped.jobTitle ?? null,
          employeeId: mapped.employeeId ?? null,
          organization: mapped.organization ?? null,
          status: 'ACTIVE',
          passwordHash: null,
        });
        newUser.recordLogin();
        await this.userRepository.create(context, newUser);

        const link = ExternalIdentity.create({
          id: generateUuid(),
          tenantId: input.tenantId,
          userId: newUser.id,
          providerId: input.providerId,
          providerSubject: input.providerSubject,
          email: normalizedEmail,
          attributes: input.attributes,
        });
        await this.userRepository.createExternalIdentity(context, link);

        await this.auditRepository.record({
          id: generateUuid(),
          tenantId: input.tenantId,
          actorUserId: newUser.id,
          eventType: AUTH_AUDIT_EVENT_TYPES.USER_PROVISIONED,
          outcome: 'SUCCESS',
          correlationId: input.correlationId,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          details: { providerId: input.providerId, mode: 'jit_provisioned', email: newUser.email },
        });
        await this.auditRepository.record({
          id: generateUuid(),
          tenantId: input.tenantId,
          actorUserId: newUser.id,
          eventType: AUTH_AUDIT_EVENT_TYPES.USER_LINKED,
          outcome: 'SUCCESS',
          correlationId: input.correlationId,
          ipAddress: input.ipAddress ?? null,
          userAgent: input.userAgent ?? null,
          details: { providerId: input.providerId, mode: 'jit_provisioned' },
        });
        user = newUser;
        isNewUser = true;
      }
    }

    if (this.jitAuthzBridge) {
      await this.jitAuthzBridge.reconcileUserRolesFromGroups({
        tenantId: input.tenantId,
        userId: user.id,
        providerId: input.providerId,
        externalGroupIdentifiers: externalGroups,
        assignDefaultRegularUserIfNew: isNewUser,
        correlationId: input.correlationId,
      });
    }

    const authResult = await this.sessionIssuance.issueSessionAndTokens({
      context,
      user,
      authMethod: input.protocol,
      providerId: input.providerId,
      externalSubject: input.providerSubject,
      mfaVerified: input.mfaVerified,
      sessionTtlSeconds: policy.sessionTtlSeconds,
      idleTimeoutSeconds: policy.idleTimeoutSeconds,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });

    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: input.tenantId,
      actorUserId: user.id,
      eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_SSO_SUCCESS,
      outcome: 'SUCCESS',
      correlationId: input.correlationId,
      ipAddress: input.ipAddress ?? null,
      userAgent: input.userAgent ?? null,
      details: {
        providerId: input.providerId,
        protocol: input.protocol,
        sessionId: authResult.sessionId,
      },
    });

    return authResult;
  }

  private async recordFailure(
    input: FederatedLoginInput,
    reason: string,
    actorUserId?: string,
  ): Promise<void> {
    await this.auditRepository.record({
      id: generateUuid(),
      tenantId: input.tenantId,
      actorUserId: actorUserId ?? null,
      eventType: AUTH_AUDIT_EVENT_TYPES.AUTH_SSO_FAILURE,
      outcome: 'FAILURE',
      correlationId: input.correlationId,
      ipAddress: input.ipAddress ?? null,
      userAgent: input.userAgent ?? null,
      details: { providerId: input.providerId, protocol: input.protocol, reason },
    });
  }
}
