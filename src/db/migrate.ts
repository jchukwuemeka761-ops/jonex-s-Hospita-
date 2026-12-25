import {readdirSync, readFileSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {neon, type NeonQueryInTransaction} from '@neondatabase/serverless';
import {readMigrationFiles, type MigrationMeta} from 'drizzle-orm/migrator';
import {
  assertSafeDevelopmentTarget,
  isNonDestructiveSql,
  type SafeDatabaseTargetInfo,
} from './target-guard.ts';

const MIGRATIONS_DIR = join(process.cwd(), 'src', 'db', 'migrations');
const MIGRATIONS_SCHEMA = 'drizzle';
const MIGRATIONS_TABLE = '__drizzle_migrations';

export interface MigrationLedgerRow {
  readonly id?: number;
  readonly hash: string;
  readonly created_at: string | number;
}

/**
 * Minimal transactional client interface implemented by @neondatabase/serverless
 * (`neon(url)` HTTP client with single-request atomic `sql.transaction(...)`).
 */
export interface TransactionalMigrationClient<Q = unknown> {
  query(text: string, params?: readonly unknown[]): Promise<ReadonlyArray<Record<string, unknown>>>;
  transaction(
    queriesOrFn: (txn: {
      query(text: string, params?: readonly unknown[]): Q;
    }) => Q[],
  ): Promise<ReadonlyArray<unknown>>;
}

export interface MigrationRunResult {
  readonly target: Omit<SafeDatabaseTargetInfo, 'error'>;
  readonly sqlFiles: readonly string[];
  readonly appliedMigrations: readonly string[];
  readonly skippedMigrations: readonly string[];
}

export interface ApplyMigrationsResult {
  readonly appliedHashes: readonly string[];
  readonly skippedHashes: readonly string[];
}

/**
 * Executes each pending migration file atomically using Neon HTTP's single-request
 * non-interactive PostgreSQL transaction API (`sql.transaction`).
 *
 * Guarantees per migration file:
 * - All SQL statements in the migration AND its `drizzle.__drizzle_migrations`
 *   ledger insertion execute inside ONE PostgreSQL transaction.
 * - If any statement (including a preflight DO $$ RAISE EXCEPTION or DDL error)
 *   fails, PostgreSQL rolls back the entire transaction and NO ledger row is inserted.
 * - Migrations already recorded (by `created_at` watermark or matching SHA-256 `hash`)
 *   are skipped to preserve strict ordering and prevent duplicate execution.
 */
export async function applyMigrationsAtomically<Q>(
  client: TransactionalMigrationClient<Q>,
  migrations: readonly MigrationMeta[],
): Promise<ApplyMigrationsResult> {
  await client.query(`CREATE SCHEMA IF NOT EXISTS "${MIGRATIONS_SCHEMA}"`);
  await client.query(`
    CREATE TABLE IF NOT EXISTS "${MIGRATIONS_SCHEMA}"."${MIGRATIONS_TABLE}" (
      id SERIAL PRIMARY KEY,
      hash text NOT NULL,
      created_at bigint
    )
  `);

  const existingRows = await client.query(
    `SELECT id, hash, created_at FROM "${MIGRATIONS_SCHEMA}"."${MIGRATIONS_TABLE}" ORDER BY created_at ASC`,
  );

  const appliedHashSet = new Set(existingRows.map((row) => String(row['hash'] ?? '')));
  let latestCreatedAt: number | null = null;
  for (const row of existingRows) {
    const ts = Number(row['created_at']);
    if (Number.isFinite(ts) && (latestCreatedAt === null || ts > latestCreatedAt)) {
      latestCreatedAt = ts;
    }
  }

  const orderedMigrations = [...migrations].sort((a, b) => a.folderMillis - b.folderMillis);
  const appliedHashes: string[] = [];
  const skippedHashes: string[] = [];

  for (const migration of orderedMigrations) {
    const alreadyRecordedByHash = appliedHashSet.has(migration.hash);
    const alreadyRecordedByWatermark =
      latestCreatedAt !== null && migration.folderMillis <= latestCreatedAt;

    if (alreadyRecordedByHash || alreadyRecordedByWatermark) {
      skippedHashes.push(migration.hash);
      continue;
    }

    const statements = migration.sql.map((stmt) => stmt.trim()).filter((stmt) => stmt.length > 0);
    if (statements.length === 0) {
      throw new Error(
        `Refusing to execute empty migration (created_at=${migration.folderMillis}).`,
      );
    }

    // All DDL/preflight statements + the migration ledger INSERT share ONE atomic transaction.
    await client.transaction((txn) => [
      ...statements.map((stmt) => txn.query(stmt)),
      txn.query(
        `INSERT INTO "${MIGRATIONS_SCHEMA}"."${MIGRATIONS_TABLE}" ("hash", "created_at") VALUES ($1, $2)`,
        [migration.hash, migration.folderMillis],
      ),
    ]);

    appliedHashSet.add(migration.hash);
    latestCreatedAt = migration.folderMillis;
    appliedHashes.push(migration.hash);
  }

  return {appliedHashes, skippedHashes};
}

export async function runMigrations(): Promise<MigrationRunResult> {
  const target = assertSafeDevelopmentTarget(process.env['DATABASE_URL'], {
    appEnv: process.env['APP_ENV'],
    nodeEnv: process.env['NODE_ENV'],
    expectedDevDbName: process.env['EXPECTED_DEV_DB_NAME'],
    expectedDevFingerprint: process.env['EXPECTED_DEV_DB_FINGERPRINT'],
  });
  console.log(
    `[db:migrate] Verified dev Neon target suffix="${target.hostSuffix}" db="${target.databaseName}" fp="${target.endpointFingerprint}" ssl="${target.sslMode || 'default'}"`,
  );

  const sqlFiles = readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  if (sqlFiles.length === 0) {
    throw new Error(`No migration SQL files found in ${MIGRATIONS_DIR}`);
  }

  for (const file of sqlFiles) {
    const content = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
    const check = isNonDestructiveSql(content);
    if (!check.safe) {
      throw new Error(
        `Refusing to execute destructive SQL in ${file}: detected ${check.matches.join(', ')}`,
      );
    }
  }

  const migrations = readMigrationFiles({migrationsFolder: MIGRATIONS_DIR});
  const sql = neon((process.env['DATABASE_URL'] ?? '').trim());

  const client: TransactionalMigrationClient<NeonQueryInTransaction> = {
    query: async (text, params = []) =>
      (await sql.query(text, [...params])) as ReadonlyArray<Record<string, unknown>>,
    transaction: async (queriesOrFn) =>
      (await sql.transaction((txn) =>
        queriesOrFn({
          query: (text, params = []) => txn.query(text, [...params]),
        }),
      )) as ReadonlyArray<unknown>,
  };

  const result = await applyMigrationsAtomically(client, migrations);
  console.log(
    `[db:migrate] Applied ${result.appliedHashes.length} atomic migration(s), skipped ${result.skippedHashes.length} already-applied migration(s).`,
  );

  return {
    target: {
      configured: target.configured,
      validUrl: target.validUrl,
      isNeon: target.isNeon,
      isPooler: target.isPooler,
      hostSuffix: target.hostSuffix,
      databaseName: target.databaseName,
      sslMode: target.sslMode,
      endpointFingerprint: target.endpointFingerprint,
      hostLooksDev: target.hostLooksDev,
      hostLooksProd: target.hostLooksProd,
    },
    sqlFiles,
    appliedMigrations: result.appliedHashes,
    skippedMigrations: result.skippedHashes,
  };
}

const isDirectExecution =
  Boolean(process.argv[1]) && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  runMigrations().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(
      '[db:migrate] Failed:',
      message.replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_DATABASE_URL]'),
    );
    process.exit(1);
  });
}
