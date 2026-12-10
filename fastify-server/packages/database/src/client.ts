import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import pg from 'pg';
import * as schema from './schema/index.js';

export type DatabaseSchema = typeof schema;
export type DrizzleDb = NodePgDatabase<DatabaseSchema>;
export type DrizzleTransaction = Parameters<Parameters<DrizzleDb['transaction']>[0]>[0];

export interface DatabaseClientConfig {
  readonly connectionString: string;
  readonly maxPoolSize?: number | undefined;
  readonly ssl?: boolean | undefined;
}

export interface DatabaseClient {
  readonly pool: pg.Pool;
  readonly db: DrizzleDb;
  healthCheck(): Promise<{ healthy: boolean; latencyMs: number; error?: string | undefined }>;
  close(): Promise<void>;
}

export function createDatabaseClient(config: DatabaseClientConfig): DatabaseClient {
  const pool = new pg.Pool({
    connectionString: config.connectionString,
    max: config.maxPoolSize ?? 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
    ssl: config.ssl ? { rejectUnauthorized: true } : false,
  });

  const db = drizzle(pool, { schema });

  return {
    pool,
    db,
    async healthCheck() {
      const start = Date.now();
      try {
        await pool.query('SELECT 1');
        return {
          healthy: true,
          latencyMs: Date.now() - start,
        };
      } catch (err) {
        return {
          healthy: false,
          latencyMs: Date.now() - start,
          error: err instanceof Error ? err.message : 'Unknown database error',
        };
      }
    },
    async close() {
      await pool.end();
    },
  };
}
