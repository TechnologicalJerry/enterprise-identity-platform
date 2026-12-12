import { Resolver } from 'node:dns/promises';
import type {
  DnsLookupResult,
  DnsResolverPort,
} from '../../application/interfaces/dns-resolver.port.js';

export class NodeDnsResolverAdapter implements DnsResolverPort {
  private readonly timeoutMs: number;

  public constructor(timeoutMs = 5000) {
    this.timeoutMs = timeoutMs;
  }

  public async resolveTxtRecords(hostname: string): Promise<DnsLookupResult> {
    const resolver = new Resolver({ timeout: this.timeoutMs, tries: 2 });
    try {
      const txtChunks = await resolver.resolveTxt(hostname);
      const records = txtChunks.map((chunks) => chunks.join(''));
      return { records };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'DNS lookup error';
      return { records: [], error: message };
    }
  }
}
