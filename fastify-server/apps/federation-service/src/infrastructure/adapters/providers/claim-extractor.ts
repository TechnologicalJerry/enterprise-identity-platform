import { DomainRuleError } from '@eip/shared-kernel';
import type { ClaimMappingConfig } from '../../../domain/entities/identity-provider.entity.js';
import type { NormalizedFederatedClaims } from '../../../application/interfaces/provider-adapter.port.js';

function firstNonEmptyString(
  claims: Record<string, unknown>,
  keys: readonly (string | undefined)[],
): string | null {
  for (const key of keys) {
    if (!key) continue;
    const val = claims[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
    if (Array.isArray(val) && typeof val[0] === 'string' && val[0].trim().length > 0) {
      return val[0].trim();
    }
  }
  return null;
}

function extractStringArray(
  claims: Record<string, unknown>,
  keys: readonly (string | undefined)[],
): string[] {
  for (const key of keys) {
    if (!key) continue;
    const val = claims[key];
    if (Array.isArray(val)) {
      return val.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
    }
    if (typeof val === 'string' && val.trim().length > 0) {
      return [val.trim()];
    }
  }
  return [];
}

function detectMfaSatisfied(claims: Record<string, unknown>): boolean {
  const amr = claims['amr'];
  if (Array.isArray(amr)) {
    const normalized = amr
      .filter((v): v is string => typeof v === 'string')
      .map((v) => v.toLowerCase());
    if (
      normalized.includes('mfa') ||
      normalized.includes('otp') ||
      normalized.includes('hwk') ||
      normalized.includes('swk') ||
      normalized.includes('fido') ||
      normalized.includes('rsa')
    ) {
      return true;
    }
  }

  const adfsAuthMethods = claims['http://schemas.microsoft.com/claims/authnmethodsreferences'];
  if (Array.isArray(adfsAuthMethods)) {
    const hasMulti = adfsAuthMethods.some(
      (v) => typeof v === 'string' && v.toLowerCase().includes('multipleauthn'),
    );
    if (hasMulti) return true;
  } else if (
    typeof adfsAuthMethods === 'string' &&
    adfsAuthMethods.toLowerCase().includes('multipleauthn')
  ) {
    return true;
  }

  const acr = claims['acr'];
  if (typeof acr === 'string' && (acr.toLowerCase().includes('mfa') || acr === '2')) {
    return true;
  }

  return false;
}

export function extractClaimsWithMapping(
  rawClaims: Record<string, unknown>,
  defaults: {
    emailKeys: readonly string[];
    displayNameKeys: readonly string[];
    givenNameKeys: readonly string[];
    familyNameKeys: readonly string[];
    groupsKeys: readonly string[];
    defaultEmailVerified: boolean;
  },
  mapping?: ClaimMappingConfig,
): NormalizedFederatedClaims {
  const subject = firstNonEmptyString(rawClaims, ['sub', 'oid', 'nameID']);
  if (!subject) {
    throw new DomainRuleError('Federated identity response missing subject identifier');
  }

  const email = firstNonEmptyString(rawClaims, [mapping?.emailAttribute, ...defaults.emailKeys]);
  if (!email) {
    throw new DomainRuleError('Federated identity response missing email claim');
  }

  const emailVerifiedRaw = rawClaims['email_verified'];
  const emailVerified =
    typeof emailVerifiedRaw === 'boolean' ? emailVerifiedRaw : defaults.defaultEmailVerified;

  const displayName = firstNonEmptyString(rawClaims, [
    mapping?.displayNameAttribute,
    ...defaults.displayNameKeys,
  ]);
  const givenName = firstNonEmptyString(rawClaims, [
    mapping?.givenNameAttribute,
    ...defaults.givenNameKeys,
  ]);
  const familyName = firstNonEmptyString(rawClaims, [
    mapping?.familyNameAttribute,
    ...defaults.familyNameKeys,
  ]);
  const groups = extractStringArray(rawClaims, [mapping?.groupsAttribute, ...defaults.groupsKeys]);

  return {
    subject,
    email: email.toLowerCase(),
    emailVerified,
    displayName,
    givenName,
    familyName,
    groups,
    mfaVerified: detectMfaSatisfied(rawClaims),
    rawAttributes: rawClaims,
  };
}
