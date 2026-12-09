export class InMemoryDnsResolver {
  private readonly records = new Map<string, string[]>();

  public setTxtRecords(hostname: string, values: string[]): void {
    this.records.set(hostname.toLowerCase(), [...values]);
  }

  public clearTxtRecords(hostname: string): void {
    this.records.delete(hostname.toLowerCase());
  }

  public async resolveTxt(hostname: string): Promise<string[]> {
    return this.records.get(hostname.toLowerCase()) ?? [];
  }
}
