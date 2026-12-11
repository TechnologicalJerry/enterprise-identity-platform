export const DOMAIN_VERIFICATION_STATUSES = [
  'PENDING',
  'VERIFIED',
  'FAILED',
  'REVOKED',
  'EXPIRED',
] as const;

export type DomainVerificationStatus = (typeof DOMAIN_VERIFICATION_STATUSES)[number];
export type DomainVerificationMethod = 'DNS_TXT';
