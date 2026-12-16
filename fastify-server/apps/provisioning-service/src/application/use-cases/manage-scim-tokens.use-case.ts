import { generateSecureHexToken, generateUuid, sha256Hex } from '@eip/security';
import { NotFoundError, UnauthorizedError } from '@eip/shared-kernel';
import { TrustedTenantContext } from '@eip/tenant-context';
import { ScimToken } from '../../domain/entities/scim-token.entity.js';
import type { ProvisioningRepositoryPort } from '../../domain/repositories/provisioning.repository.js';
import type { ProvisioningAuditBridgePort } from '../interfaces/provisioning-bridge.port.js';

export interface ScimTokenSummaryDto {
  readonly id: string;
  readonly tenantId: string;
  readonly name: string;
  readonly tokenPrefix: string;
  readonly expiresAt: string | null;
  readonly lastUsedAt: string | null;
  readonly revokedAt: string | null;
  readonly createdAt: string;
}

export interface CreatedScimTokenDto extends ScimTokenSummaryDto {
  readonly plainTextToken: string;
}

function toSummary(token: ScimToken): ScimTokenSummaryDto {
  return {
    id: token.id,
    tenantId: token.tenantId,
    name: token.name,
    tokenPrefix: token.tokenPrefix,
    expiresAt: token.expiresAt ? token.expiresAt.toISOString() : null,
    lastUsedAt: token.lastUsedAt ? token.lastUsedAt.toISOString() : null,
    revokedAt: token.revokedAt ? token.revokedAt.toISOString() : null,
    createdAt: token.createdAt.toISOString(),
  };
}

export class ManageScimTokensUseCase {
  public constructor(
    private readonly repo: ProvisioningRepositoryPort,
    private readonly auditBridge: ProvisioningAuditBridgePort,
  ) {}

  public async createToken(
    context: TrustedTenantContext,
    input: { name: string; expiresInDays?: number | undefined },
  ): Promise<CreatedScimTokenDto> {
    const rawSecret = generateSecureHexToken(32);
    const plainTextToken = `eip_scim_${rawSecret}`;
    const tokenPrefix = plainTextToken.slice(0, 16);
    const tokenHash = sha256Hex(plainTextToken);

    const expiresAt =
      input.expiresInDays !== undefined
        ? new Date(Date.now() + input.expiresInDays * 86_400_000)
        : null;

    const token = ScimToken.create({
      id: generateUuid(),
      tenantId: context.tenantId,
      name: input.name,
      tokenPrefix,
      tokenHash,
      createdBy: context.actorId ?? null,
      expiresAt,
    });

    await this.repo.createScimToken(context, token);

    await this.auditBridge.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'SCIM_TOKEN_CREATED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { tokenId: token.id, name: token.name, tokenPrefix },
    });

    return {
      ...toSummary(token),
      plainTextToken,
    };
  }

  public async listTokens(context: TrustedTenantContext): Promise<ScimTokenSummaryDto[]> {
    const tokens = await this.repo.listScimTokens(context);
    return tokens.map(toSummary);
  }

  public async revokeToken(context: TrustedTenantContext, tokenId: string): Promise<void> {
    const revoked = await this.repo.revokeScimToken(context, tokenId);
    if (!revoked) {
      throw new NotFoundError('ScimToken', tokenId);
    }

    await this.auditBridge.record({
      tenantId: context.tenantId,
      actorUserId: context.actorId ?? null,
      eventType: 'SCIM_TOKEN_REVOKED',
      outcome: 'SUCCESS',
      correlationId: context.correlationId,
      details: { tokenId },
    });
  }

  public async authenticateBearerToken(
    rawToken: string,
    correlationId: string,
  ): Promise<TrustedTenantContext> {
    const tokenHash = sha256Hex(rawToken);
    const token = await this.repo.findScimTokenByHashLookup(tokenHash);
    if (!token || !token.isUsable()) {
      throw new UnauthorizedError('Invalid, expired, or revoked SCIM bearer token');
    }

    const ctx = TrustedTenantContext.createTrusted({
      tenantId: token.tenantId,
      source: 'auth_token',
      correlationId,
      actorId: `scim-token:${token.id}`,
    });
    await this.repo.touchScimTokenLastUsed(ctx, token.id);
    return ctx;
  }
}
