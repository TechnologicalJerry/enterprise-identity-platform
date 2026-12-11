export interface DnsLookupResult {
  readonly records: string[];
  readonly error?: string | undefined;
}

export interface DnsResolverPort {
  resolveTxtRecords(hostname: string): Promise<DnsLookupResult>;
}
