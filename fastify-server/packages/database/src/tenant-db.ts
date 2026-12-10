import { sql } from 'drizzle-orm';
import { TenantIsolationError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from '@eip/tenant-context';
import type { DatabaseClient, DrizzleTransaction } from './client.js';

export type DbAccessScope =
  'tenant' | 'platform' | 'domain_lookup' | 'session_lookup' | 'scim_token_lookup';

export class TenantDatabaseContext {
  private readonly client: DatabaseClient;

  public constructor(client: DatabaseClient) {
    this.client = client;
  }

  public async withTenant<T>(
    context: TrustedTenantContext,
    fn: (tx: DrizzleTransaction) => Promise<T>,
  ): Promise<T> {
    if (!context.tenantId) {
      throw new TenantIsolationError('Trusted tenant identifier is required');
    }

    return this.client.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT set_config('app.access_scope', 'tenant', true), set_config('app.current_tenant_id', ${context.tenantId}, true)`,
      );
      return fn(tx);
    });
  }

  public async withPlatformScope<T>(fn: (tx: DrizzleTransaction) => Promise<T>): Promise<T> {
    return this.client.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT set_config('app.access_scope', 'platform', true), set_config('app.current_tenant_id', '', true)`,
      );
      return fn(tx);
    });
  }

  public async withDomainLookupScope<T>(fn: (tx: DrizzleTransaction) => Promise<T>): Promise<T> {
    return this.client.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT set_config('app.access_scope', 'domain_lookup', true), set_config('app.current_tenant_id', '', true)`,
      );
      return fn(tx);
    });
  }

  public async withSessionLookupScope<T>(fn: (tx: DrizzleTransaction) => Promise<T>): Promise<T> {
    return this.client.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT set_config('app.access_scope', 'session_lookup', true), set_config('app.current_tenant_id', '', true)`,
      );
      return fn(tx);
    });
  }

  public async withScimTokenLookupScope<T>(fn: (tx: DrizzleTransaction) => Promise<T>): Promise<T> {
    return this.client.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT set_config('app.access_scope', 'scim_token_lookup', true), set_config('app.current_tenant_id', '', true)`,
      );
      return fn(tx);
    });
  }
}
