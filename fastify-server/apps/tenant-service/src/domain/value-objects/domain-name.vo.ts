import { DomainRuleError, ValueObject } from '@eip/shared-kernel';

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

interface DomainNameProps {
  readonly value: string;
}

export class DomainName extends ValueObject<DomainNameProps> {
  public get value(): string {
    return this.props.value;
  }

  public get verificationRecordName(): string {
    return `_eip-verification.${this.props.value}`;
  }

  public static create(raw: string): DomainName {
    const normalized = raw.trim().toLowerCase().replace(/\.+$/, '');
    if (normalized.length < 3 || normalized.length > 253) {
      throw new DomainRuleError('Domain name must be between 3 and 253 characters');
    }
    if (normalized.includes('*') || normalized.includes(':')) {
      throw new DomainRuleError('Wildcard and port-qualified domains are not permitted');
    }
    if (IPV4_REGEX.test(normalized)) {
      throw new DomainRuleError('IP addresses cannot be registered as enterprise domains');
    }
    const labels = normalized.split('.');
    if (labels.length < 2) {
      throw new DomainRuleError('Domain name must be a valid fully qualified domain name');
    }
    for (const label of labels) {
      if (!DOMAIN_LABEL_REGEX.test(label)) {
        throw new DomainRuleError(`Invalid DNS label '${label}' in domain name`);
      }
    }
    const tld = labels[labels.length - 1];
    if (!tld || /^\d+$/.test(tld) || tld.length < 2) {
      throw new DomainRuleError('Domain name must end with a valid top-level domain');
    }
    return new DomainName({ value: normalized });
  }

  public static extractFromEmail(email: string): DomainName {
    const trimmed = email.trim().toLowerCase();
    const atIndex = trimmed.lastIndexOf('@');
    if (atIndex <= 0 || atIndex === trimmed.length - 1) {
      throw new DomainRuleError('Invalid email address for domain resolution');
    }
    return DomainName.create(trimmed.slice(atIndex + 1));
  }
}
