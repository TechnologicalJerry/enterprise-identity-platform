import { describe, expect, it } from 'vitest';
import { TenantSettings } from '../entities/tenant-settings.entity.js';
import { Tenant } from '../entities/tenant.entity.js';
import { TenantDomain } from '../entities/domain.entity.js';
import { DomainVerificationService } from '../services/domain-verification.service.js';
import { DomainName } from '../value-objects/domain-name.vo.js';
import { TenantSlug } from '../value-objects/tenant-slug.vo.js';

describe('Tenant & Domain Domain Layer', () => {
  it('normalizes valid slugs and rejects reserved slugs', () => {
    expect(TenantSlug.create('  Acme-Corp ').value).toBe('acme-corp');
    expect(() => TenantSlug.create('admin')).toThrow(/reserved/i);
    expect(() => TenantSlug.create('-bad-slug')).toThrow();
  });

  it('enforces valid tenant lifecycle transitions', () => {
    const tenant = Tenant.create({
      id: '11111111-1111-4111-8111-111111111111',
      eventId: '22222222-2222-4222-8222-222222222222',
      name: 'Acme Corp',
      slug: 'acme-corp',
      organizationName: 'Acme Corporation',
    });

    expect(tenant.status).toBe('ACTIVE');
    tenant.transitionStatus({
      to: 'SUSPENDED',
      eventId: '33333333-3333-4333-8333-333333333333',
      reason: 'Billing hold',
    });
    expect(tenant.status).toBe('SUSPENDED');

    tenant.transitionStatus({
      to: 'DELETED',
      eventId: '44444444-4444-4444-8444-444444444444',
    });
    expect(tenant.status).toBe('DELETED');
    expect(tenant.deletedAt).not.toBeNull();

    expect(() => {
      tenant.transitionStatus({
        to: 'ACTIVE',
        eventId: '55555555-5555-4555-8555-555555555555',
      });
    }).toThrow(/Invalid tenant lifecycle transition/);
  });

  it('enforces TenantSettings SSO and timeout invariants', () => {
    const settings = TenantSettings.createDefault({
      id: '11111111-1111-4111-8111-111111111111',
      tenantId: '22222222-2222-4222-8222-222222222222',
    });

    expect(() => {
      settings.update({ enforceSso: true, allowLocalAuth: true });
    }).toThrow(/Cannot enforce SSO/);
    expect(() => {
      settings.update({ sessionTtlSeconds: 600, idleTimeoutSeconds: 900 });
    }).toThrow(/idleTimeoutSeconds/);

    settings.update({
      allowLocalAuth: false,
      enforceSso: true,
      requireMfa: true,
      allowedAuthMethods: ['OIDC'],
    });
    expect(settings.enforceSso).toBe(true);
    expect(settings.requireMfa).toBe(true);
  });

  it('validates domain names and extracts domain from email', () => {
    const domain = DomainName.create('  Corp.Example.COM. ');
    expect(domain.value).toBe('corp.example.com');
    expect(domain.verificationRecordName).toBe('_eip-verification.corp.example.com');
    expect(DomainName.extractFromEmail('Alice@Acme.io').value).toBe('acme.io');
    expect(() => DomainName.create('*.acme.com')).toThrow();
    expect(() => DomainName.create('192.168.1.1')).toThrow();
  });

  it('verifies DNS TXT tokens in constant time and handles revalidation revocation', () => {
    const verificationService = new DomainVerificationService();
    const domain = TenantDomain.register({
      id: '11111111-1111-4111-8111-111111111111',
      eventId: '22222222-2222-4222-8222-222222222222',
      tenantId: '33333333-3333-4333-8333-333333333333',
      domainName: 'acme.com',
      verificationToken: 'abc123token',
      isPrimary: false,
      expiryHours: 168,
    });

    expect(
      verificationService.matchesTxtRecords(
        ['v=spf1 include:_spf.google.com ~all', domain.expectedTxtRecordValue],
        domain.expectedTxtRecordValue,
      ),
    ).toBe(true);

    expect(
      verificationService.matchesTxtRecords(
        ['eip-verification=wrong'],
        domain.expectedTxtRecordValue,
      ),
    ).toBe(false);

    domain.markVerified({
      revalidationIntervalDays: 30,
      eventId: '44444444-4444-4444-8444-444444444444',
    });
    expect(domain.status).toBe('VERIFIED');
    expect(domain.verifiedAt).not.toBeNull();

    domain.markRevalidationFailed({
      reason: 'TXT record removed',
      eventId: '55555555-5555-4555-8555-555555555555',
    });
    expect(domain.status).toBe('REVOKED');
    expect(domain.isPrimary).toBe(false);
  });
});
