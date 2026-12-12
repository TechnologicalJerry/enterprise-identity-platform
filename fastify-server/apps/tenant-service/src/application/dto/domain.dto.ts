import type { TenantDomain } from '../../domain/entities/domain.entity.js';
import type {
  DomainVerificationMethod,
  DomainVerificationStatus,
} from '../../domain/value-objects/domain-verification-status.vo.js';

export interface TenantDomainDto {
  readonly id: string;
  readonly tenantId: string;
  readonly domainName: string;
  readonly isPrimary: boolean;
  readonly status: DomainVerificationStatus;
  readonly verificationMethod: DomainVerificationMethod;
  readonly verificationRecordName: string;
  readonly expectedTxtValue: string;
  readonly verificationAttempts: number;
  readonly lastCheckedAt: string | null;
  readonly verifiedAt: string | null;
  readonly expiresAt: string;
  readonly nextRevalidationAt: string | null;
  readonly failureReason: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface VerifiedDomainResolutionDto {
  readonly tenantId: string;
  readonly tenantSlug: string;
  readonly tenantName: string;
  readonly organizationName: string;
  readonly domainId: string;
  readonly domainName: string;
  readonly verifiedAt: string | null;
}

export function toTenantDomainDto(domain: TenantDomain): TenantDomainDto {
  return {
    id: domain.id,
    tenantId: domain.tenantId,
    domainName: domain.domainName,
    isPrimary: domain.isPrimary,
    status: domain.status,
    verificationMethod: domain.verificationMethod,
    verificationRecordName: domain.verificationRecordName,
    expectedTxtValue: domain.expectedTxtRecordValue,
    verificationAttempts: domain.verificationAttempts,
    lastCheckedAt: domain.lastCheckedAt ? domain.lastCheckedAt.toISOString() : null,
    verifiedAt: domain.verifiedAt ? domain.verifiedAt.toISOString() : null,
    expiresAt: domain.expiresAt.toISOString(),
    nextRevalidationAt: domain.nextRevalidationAt ? domain.nextRevalidationAt.toISOString() : null,
    failureReason: domain.failureReason,
    createdAt: domain.createdAt.toISOString(),
    updatedAt: domain.updatedAt.toISOString(),
  };
}
