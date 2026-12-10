import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

export interface MigrationResult {
  readonly applied: string[];
  readonly skipped: string[];
}

export async function runMigrations(
  connectionString: string,
  migrationsDir?: string,
): Promise<MigrationResult> {
  const resolvedDir =
    migrationsDir ??
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/migrations');

  const pool = new pg.Pool({ connectionString, max: 2 });
  const applied: string[] = [];
  const skipped: string[] = [];

  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename TEXT PRIMARY KEY,
        checksum TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const entries = await readdir(resolvedDir);
    const sqlFiles = entries.filter((name) => name.endsWith('.sql')).sort();

    for (const filename of sqlFiles) {
      const fullPath = path.join(resolvedDir, filename);
      const sqlContent = await readFile(fullPath, 'utf8');
      const checksum = createHash('sha256').update(sqlContent, 'utf8').digest('hex');

      const existing = await pool.query<{ checksum: string }>(
        'SELECT checksum FROM schema_migrations WHERE filename = $1',
        [filename],
      );

      if (existing.rows.length > 0) {
        const recorded = existing.rows[0]?.checksum;
        if (recorded !== checksum) {
          throw new Error(
            `Migration checksum mismatch for ${filename}. Never modify an already-applied migration.`,
          );
        }
        skipped.push(filename);
        continue;
      }

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(sqlContent);
        await client.query('INSERT INTO schema_migrations (filename, checksum) VALUES ($1, $2)', [
          filename,
          checksum,
        ]);
        await client.query('COMMIT');
        applied.push(filename);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    }

    return { applied, skipped };
  } finally {
    await pool.end();
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  const connectionString = process.env['DATABASE_MIGRATION_URL'] ?? process.env['DATABASE_URL'];
  if (!connectionString) {
    console.error('DATABASE_MIGRATION_URL or DATABASE_URL environment variable is required');
    process.exit(1);
  }

  runMigrations(connectionString)
    .then((result) => {
      console.log(
        JSON.stringify({
          event: 'migrations_completed',
          applied: result.applied,
          skipped: result.skipped,
        }),
      );
    })
    .catch((err: unknown) => {
      console.error('Migration failed:', err);
      process.exit(1);
    });
}
