import {neon} from '@neondatabase/serverless';
import {drizzle, type NeonHttpDatabase} from 'drizzle-orm/neon-http';
import {schema} from './schema.ts';
import {
  assertSafeDevelopmentTarget,
  inspectDatabaseUrl,
  type SafeDatabaseTargetInfo,
} from './target-guard.ts';

let cachedDb: NeonHttpDatabase<typeof schema> | null = null;
let cachedUrlKey = '';

export function getDb(): NeonHttpDatabase<typeof schema> {
  const rawUrl = process.env['DATABASE_URL']?.trim() ?? '';
  const target = inspectDatabaseUrl(rawUrl);
  if (!target.configured || !target.validUrl) {
    throw new Error(target.error ?? 'DATABASE_URL is not configured.');
  }
  if (!cachedDb || cachedUrlKey !== rawUrl) {
    const client = neon(rawUrl);
    cachedDb = drizzle(client, {schema});
    cachedUrlKey = rawUrl;
  }
  return cachedDb;
}

export interface DatabaseRuntimeSafety {
  readonly appEnv: string;
  readonly nodeEnv: string;
  readonly sessionSecretConfigured: boolean;
  readonly sessionSecretMeetsMinLength: boolean;
  readonly expectedDevDbNameConfigured: boolean;
  readonly expectedDevDbNameMatches: boolean | null;
  readonly expectedDevFingerprintConfigured: boolean;
  readonly expectedDevFingerprintMatches: boolean | null;
  readonly devTargetGuardPassed: boolean;
  readonly devTargetGuardError: string | null;
}

export interface DatabaseHealthReport {
  readonly status: 'ok' | 'unconfigured' | 'error';
  readonly configured: boolean;
  readonly connected: boolean;
  readonly latencyMs: number | null;
  readonly target: Omit<SafeDatabaseTargetInfo, 'error'>;
  readonly runtime: DatabaseRuntimeSafety;
  readonly serverVersion: string | null;
  readonly publicTablesCount: number | null;
  readonly phase1TablesPresent: readonly string[];
  readonly phase1TablesMissing: readonly string[];
  readonly error?: string;
}

export const PHASE1_EXPECTED_TABLES: readonly string[] = [
  'departments',
  'roles',
  'permissions',
  'role_permissions',
  'users',
  'user_roles',
  'staff_profiles',
  'doctor_profiles',
  'sessions',
  'audit_logs',
  'clinical_services',
  'appointments',
];

function sanitizeDbError(err: unknown): string {
  const msg = err instanceof Error ? err.message : 'Database connectivity check failed.';
  return msg
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_DATABASE_URL]')
    .slice(0, 200);
}

function buildRuntimeSafety(
  rawUrl: string,
  target: SafeDatabaseTargetInfo,
  resolvedDbName?: string,
): DatabaseRuntimeSafety {
  const appEnv = (process.env['APP_ENV'] ?? '').trim();
  const nodeEnv = (process.env['NODE_ENV'] ?? '').trim();
  const sessionSecret = (process.env['SESSION_SECRET'] ?? '').trim();
  const expectedDbName = (process.env['EXPECTED_DEV_DB_NAME'] ?? '').trim();
  const expectedFingerprint = (process.env['EXPECTED_DEV_DB_FINGERPRINT'] ?? '').trim();
  const effectiveDbName = resolvedDbName || target.databaseName;

  let guardPassed = false;
  let guardError: string | null = null;
  try {
    assertSafeDevelopmentTarget(rawUrl, {
      appEnv,
      nodeEnv,
      expectedDevDbName: expectedDbName,
      expectedDevFingerprint: expectedFingerprint,
    });
    guardPassed = true;
  } catch (err) {
    guardError = sanitizeDbError(err);
  }

  return {
    appEnv: appEnv || '(unset)',
    nodeEnv: nodeEnv || '(unset)',
    sessionSecretConfigured: sessionSecret.length > 0,
    sessionSecretMeetsMinLength: sessionSecret.length >= 32,
    expectedDevDbNameConfigured: expectedDbName.length > 0,
    expectedDevDbNameMatches: expectedDbName ? effectiveDbName === expectedDbName : null,
    expectedDevFingerprintConfigured: expectedFingerprint.length > 0,
    expectedDevFingerprintMatches: expectedFingerprint
      ? target.endpointFingerprint === expectedFingerprint
      : null,
    devTargetGuardPassed: guardPassed,
    devTargetGuardError: guardError,
  };
}

/**
 * Performs a read-only SELECT health check against Neon PostgreSQL.
 * Never returns connection strings, credentials, or usernames.
 */
export async function checkDatabaseHealth(): Promise<DatabaseHealthReport> {
  const rawUrl = process.env['DATABASE_URL']?.trim() ?? '';
  const target = inspectDatabaseUrl(rawUrl);
  const safeTarget = {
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
  };

  if (!target.configured || !target.validUrl) {
    return {
      status: 'unconfigured',
      configured: target.configured,
      connected: false,
      latencyMs: null,
      target: safeTarget,
      runtime: buildRuntimeSafety(rawUrl, target),
      serverVersion: null,
      publicTablesCount: null,
      phase1TablesPresent: [],
      phase1TablesMissing: [...PHASE1_EXPECTED_TABLES],
      error: target.error ?? 'DATABASE_URL is not configured in the server environment.',
    };
  }

  const startedAt = Date.now();
  try {
    const client = neon(rawUrl);
    const pingRows = (await client`SELECT version() AS version, current_database() AS db_name`) as Array<{
      version?: string;
      db_name?: string;
    }>;
    const tableRows = (await client`
      SELECT table_name
      FROM information_schema.tables
      WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
      ORDER BY table_name
    `) as Array<{table_name?: string}>;

    const existingSet = new Set(
      tableRows.map((row) => String(row.table_name ?? '')).filter(Boolean),
    );
    const present = PHASE1_EXPECTED_TABLES.filter((t) => existingSet.has(t));
    const missing = PHASE1_EXPECTED_TABLES.filter((t) => !existingSet.has(t));
    const actualDbName = pingRows[0]?.db_name || safeTarget.databaseName;

    return {
      status: 'ok',
      configured: true,
      connected: true,
      latencyMs: Date.now() - startedAt,
      target: {
        ...safeTarget,
        databaseName: actualDbName,
      },
      runtime: buildRuntimeSafety(rawUrl, target, actualDbName),
      serverVersion: pingRows[0]?.version ? String(pingRows[0].version).split(' ').slice(0, 2).join(' ') : null,
      publicTablesCount: existingSet.size,
      phase1TablesPresent: present,
      phase1TablesMissing: missing,
    };
  } catch (err) {
    return {
      status: 'error',
      configured: true,
      connected: false,
      latencyMs: Date.now() - startedAt,
      target: safeTarget,
      runtime: buildRuntimeSafety(rawUrl, target),
      serverVersion: null,
      publicTablesCount: null,
      phase1TablesPresent: [],
      phase1TablesMissing: [...PHASE1_EXPECTED_TABLES],
      error: sanitizeDbError(err),
    };
  }
}
