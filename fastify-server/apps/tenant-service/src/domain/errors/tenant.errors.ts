import { ConflictError, DomainRuleError, NotFoundError } from '@eip/shared-kernel';

export class TenantNotFoundError extends NotFoundError {
  public constructor(identifier: string) {
    super('Tenant', identifier);
  }
}

export class TenantSlugTakenError extends ConflictError {
  public constructor(slug: string) {
    super(`Tenant slug '${slug}' is already in use`);
  }
}

export class TenantInactiveError extends DomainRuleError {
  public constructor(tenantId: string, status: string) {
    super(`Tenant '${tenantId}' cannot perform this operation while in '${status}' status`);
  }
}

export class DomainNotFoundError extends NotFoundError {
  public constructor(identifier: string) {
    super('TenantDomain', identifier);
  }
}

export class DomainAlreadyRegisteredError extends ConflictError {
  public constructor(domainName: string) {
    super(`Domain '${domainName}' is already registered for this tenant`);
  }
}

export class DomainAlreadyVerifiedByAnotherTenantError extends ConflictError {
  public constructor(domainName: string) {
    super(`Domain '${domainName}' is already verified by another tenant`);
  }
}

export class DomainVerificationExpiredError extends DomainRuleError {
  public constructor(domainName: string) {
    super(`Verification challenge for domain '${domainName}' has expired; regenerate challenge`);
  }
}
