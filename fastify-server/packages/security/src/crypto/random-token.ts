import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

export function generateUuid(): string {
  return randomUUID();
}

export function generateSecureHexToken(byteLength = 24): string {
  return randomBytes(byteLength).toString('hex');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}
