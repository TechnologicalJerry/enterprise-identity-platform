import { lookup } from 'node:dns/promises';
import net from 'node:net';
import { DomainRuleError } from '@eip/shared-kernel';

export interface SsrfGuardOptions {
  readonly allowPrivateUrls?: boolean | undefined;
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((part) => Number.parseInt(part, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
  const [a, b] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA
  if (normalized.startsWith('fe80:')) return true; // Link-local
  if (normalized.startsWith('ff')) return true; // Multicast
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice('::ffff:'.length);
    if (net.isIPv4(v4)) return isBlockedIpv4(v4);
  }
  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) return isBlockedIpv4(ip);
  if (version === 6) return isBlockedIpv6(ip);
  return true;
}

export async function assertSafeExternalUrl(
  rawUrl: string,
  options: SsrfGuardOptions = {},
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new DomainRuleError(`Invalid external URL: '${rawUrl}'`);
  }

  if (parsed.username || parsed.password) {
    throw new DomainRuleError('Credentials embedded in external URLs are not permitted');
  }

  const allowPrivate = options.allowPrivateUrls ?? false;
  if (parsed.protocol !== 'https:' && !(allowPrivate && parsed.protocol === 'http:')) {
    throw new DomainRuleError('External identity provider URLs must use HTTPS');
  }

  if (allowPrivate) {
    return parsed;
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new DomainRuleError(`Blocked private hostname '${hostname}'`);
  }

  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname)) {
      throw new DomainRuleError(`Blocked private or reserved IP address '${hostname}'`);
    }
    return parsed;
  }

  let resolved: { address: string }[];
  try {
    resolved = await lookup(hostname, { all: true });
  } catch {
    throw new DomainRuleError(`Unable to resolve external hostname '${hostname}'`);
  }

  if (resolved.length === 0) {
    throw new DomainRuleError(`No DNS records found for '${hostname}'`);
  }

  for (const record of resolved) {
    if (isBlockedIpAddress(record.address)) {
      throw new DomainRuleError(
        `External hostname '${hostname}' resolved to blocked IP '${record.address}'`,
      );
    }
  }

  return parsed;
}
