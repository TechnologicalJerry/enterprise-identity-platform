import { DomainRuleError, ValueObject } from '@eip/shared-kernel';

const SLUG_REGEX = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$/;
const RESERVED_SLUGS = new Set([
  'admin',
  'api',
  'auth',
  'docs',
  'health',
  'platform',
  'ready',
  'scim',
  'sso',
  'system',
]);

interface TenantSlugProps {
  readonly value: string;
}

export class TenantSlug extends ValueObject<TenantSlugProps> {
  public get value(): string {
    return this.props.value;
  }

  public static create(raw: string): TenantSlug {
    const normalized = raw.trim().toLowerCase();
    if (!SLUG_REGEX.test(normalized)) {
      throw new DomainRuleError(
        'Tenant slug must be 3-63 characters, lowercase alphanumeric with internal hyphens',
      );
    }
    if (RESERVED_SLUGS.has(normalized)) {
      throw new DomainRuleError(`Tenant slug '${normalized}' is reserved`);
    }
    return new TenantSlug({ value: normalized });
  }
}
