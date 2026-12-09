import { describe, expect, it } from 'vitest';
import { InMemoryEphemeralStore } from '../cache/ephemeral-store.port.js';
import { assertSafeExternalUrl } from '../network/ssrf-guard.js';
import { Argon2PasswordHasher } from '../password/argon2-password-hasher.js';
import { JwtTokenService } from '../tokens/jwt-token-service.js';

describe('Phase 2 Security Primitives', () => {
  it('hashes and verifies passwords with Argon2id', async () => {
    const hasher = new Argon2PasswordHasher();
    const hash = await hasher.hash('SuperSecret#2026!');

    expect(hash.startsWith('$argon2id$')).toBe(true);
    expect(await hasher.verify(hash, 'SuperSecret#2026!')).toBe(true);
    expect(await hasher.verify(hash, 'WrongPassword!')).toBe(false);
    await expect(hasher.hash('short')).rejects.toThrow();
  });

  it('signs and verifies JWT access tokens and rejects tampered tokens', async () => {
    const jwtService = new JwtTokenService({
      signingSecret: 'unit-test-signing-secret-with-at-least-32-bytes',
      issuer: 'https://identity.enterprise.local',
      audience: 'enterprise-identity-api',
      accessTokenTtlSeconds: 900,
    });

    const { token } = await jwtService.signAccessToken({
      sub: '11111111-1111-4111-8111-111111111111',
      tid: '22222222-2222-4222-8222-222222222222',
      sid: '33333333-3333-4333-8333-333333333333',
      authMethod: 'LOCAL',
      mfa: false,
    });

    const claims = await jwtService.verifyAccessToken(token);
    expect(claims.sub).toBe('11111111-1111-4111-8111-111111111111');
    expect(claims.tid).toBe('22222222-2222-4222-8222-222222222222');

    const tampered = `${token.slice(0, -4)}xxxx`;
    await expect(jwtService.verifyAccessToken(tampered)).rejects.toThrow();
  });

  it('blocks SSRF targets including localhost, link-local metadata, and RFC1918 IPs', async () => {
    await expect(assertSafeExternalUrl('http://127.0.0.1:8200')).rejects.toThrow();
    await expect(
      assertSafeExternalUrl('https://169.254.169.254/latest/meta-data'),
    ).rejects.toThrow();
    await expect(assertSafeExternalUrl('https://10.0.0.1/oidc')).rejects.toThrow();
    await expect(assertSafeExternalUrl('https://localhost/metadata')).rejects.toThrow();
    await expect(assertSafeExternalUrl('https://user:pass@example.com')).rejects.toThrow();

    const allowedPrivate = await assertSafeExternalUrl('http://localhost:8080/realms/dev', {
      allowPrivateUrls: true,
    });
    expect(allowedPrivate.hostname).toBe('localhost');
  });

  it('enforces single-use consume and atomic setIfAbsent in EphemeralStore', async () => {
    const store = new InMemoryEphemeralStore();
    await store.set('tx:state1', 'payload', 60);
    expect(await store.consume('tx:state1')).toBe('payload');
    expect(await store.consume('tx:state1')).toBeNull();

    expect(await store.setIfAbsent('replay:id1', '1', 60)).toBe(true);
    expect(await store.setIfAbsent('replay:id1', '1', 60)).toBe(false);
  });
});
