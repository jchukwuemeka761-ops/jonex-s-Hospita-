import {createHash} from 'node:crypto';

export interface SafeDatabaseTargetInfo {
  readonly configured: boolean;
  readonly validUrl: boolean;
  readonly isNeon: boolean;
  readonly isPooler: boolean;
  readonly hostSuffix: string;
  readonly databaseName: string;
  readonly sslMode: string;
  readonly endpointFingerprint: string;
  readonly hostLooksDev: boolean;
  readonly hostLooksProd: boolean;
  readonly error?: string;
}

export interface DevTargetGuardOptions {
  readonly appEnv?: string;
  readonly nodeEnv?: string;
  readonly expectedDevDbName?: string;
  readonly expectedDevFingerprint?: string;
}

const PROD_NAME_PATTERN = /(^|[-_.])(prod|production|live|main)([-_.]|$)/i;
const DEV_NAME_PATTERN = /(^|[-_.])(dev|development|staging|test|preview|demo|branch)([-_.]|$)/i;

/**
 * Extracts strictly non-secret metadata from a PostgreSQL connection string.
 * Never returns credentials, usernames, full hostnames, or query secrets.
 * endpointFingerprint is a one-way 12-char SHA-256 digest of host/databaseName
 * so branch switches can be positively verified without exposing host details.
 */
export function inspectDatabaseUrl(rawUrl: string | undefined): SafeDatabaseTargetInfo {
  const trimmed = rawUrl?.trim() ?? '';
  if (!trimmed) {
    return {
      configured: false,
      validUrl: false,
      isNeon: false,
      isPooler: false,
      hostSuffix: '',
      databaseName: '',
      sslMode: '',
      endpointFingerprint: '',
      hostLooksDev: false,
      hostLooksProd: false,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      configured: true,
      validUrl: false,
      isNeon: false,
      isPooler: false,
      hostSuffix: '',
      databaseName: '',
      sslMode: '',
      endpointFingerprint: '',
      hostLooksDev: false,
      hostLooksProd: false,
      error: 'DATABASE_URL is not a valid PostgreSQL connection URL.',
    };
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    return {
      configured: true,
      validUrl: false,
      isNeon: false,
      isPooler: false,
      hostSuffix: '',
      databaseName: '',
      sslMode: '',
      endpointFingerprint: '',
      hostLooksDev: false,
      hostLooksProd: false,
      error: 'DATABASE_URL must use the postgres:// or postgresql:// scheme.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  const hostParts = host.split('.');
  const hostSuffix = hostParts.length >= 3 ? hostParts.slice(-3).join('.') : host;
  const isNeon = host.endsWith('.neon.tech');
  const isPooler = host.includes('-pooler.');
  const databaseName = decodeURIComponent(parsed.pathname.replace(/^\//, ''));
  const sslMode = parsed.searchParams.get('sslmode') ?? '';
  const combinedLabel = `${host} ${databaseName}`;
  const endpointFingerprint = createHash('sha256')
    .update(`${host}/${databaseName}`)
    .digest('hex')
    .slice(0, 12);

  return {
    configured: true,
    validUrl: true,
    isNeon,
    isPooler,
    hostSuffix,
    databaseName,
    sslMode,
    endpointFingerprint,
    hostLooksDev: DEV_NAME_PATTERN.test(combinedLabel),
    hostLooksProd: PROD_NAME_PATTERN.test(combinedLabel),
  };
}

/**
 * Strictly enforces that migrations and synthetic seeds run ONLY when:
 * 1. APP_ENV is explicitly set to "development"
 * 2. NODE_ENV is NOT "production"
 * 3. DATABASE_URL is a valid TLS-enabled Neon PostgreSQL URL
 * 4. The host/database name does not look like production/live/main
 * 5. EXPECTED_DEV_DB_FINGERPRINT is present, exactly 12 lowercase hex chars,
 *    and matches the calculated endpointFingerprint
 * 6. Optional EXPECTED_DEV_DB_NAME matches when configured
 */
const FINGERPRINT_PATTERN = /^[0-9a-f]{12}$/;

export function assertSafeDevelopmentTarget(
  rawUrl: string | undefined,
  options: DevTargetGuardOptions = {},
): SafeDatabaseTargetInfo {
  const appEnv = (options.appEnv ?? process.env['APP_ENV'] ?? '').trim().toLowerCase();
  const nodeEnv = (options.nodeEnv ?? process.env['NODE_ENV'] ?? '').trim().toLowerCase();

  if (nodeEnv === 'production') {
    throw new Error(
      'Refusing to execute development migration/seed while NODE_ENV=production.',
    );
  }
  if (appEnv !== 'development') {
    throw new Error(
      `Refusing to execute development migration/seed unless APP_ENV=development (got "${appEnv || 'unset'}").`,
    );
  }

  const info = inspectDatabaseUrl(rawUrl);
  if (!info.configured) {
    throw new Error(
      'DATABASE_URL is not set. Configure the Neon development branch URL in Settings > Secrets.',
    );
  }
  if (!info.validUrl) {
    throw new Error(info.error ?? 'DATABASE_URL is invalid.');
  }
  if (!info.isNeon) {
    throw new Error(
      `Refusing to run against non-Neon host suffix "${info.hostSuffix}". Phase 1 targets Neon development PostgreSQL only.`,
    );
  }
  if (info.hostLooksProd) {
    throw new Error(
      `Refusing to run against a production-looking database target ("${info.databaseName}"). Use a dedicated Neon development branch.`,
    );
  }
  if (info.sslMode.toLowerCase() === 'disable') {
    throw new Error('Refusing to connect with sslmode=disable. TLS encryption is required.');
  }

  const expectedDbName = (
    options.expectedDevDbName ?? process.env['EXPECTED_DEV_DB_NAME'] ?? ''
  ).trim();
  if (expectedDbName && info.databaseName !== expectedDbName) {
    throw new Error(
      `Database name mismatch: expected "${expectedDbName}", got "${info.databaseName}".`,
    );
  }

  const rawExpectedFingerprint =
    options.expectedDevFingerprint ?? process.env['EXPECTED_DEV_DB_FINGERPRINT'];
  const expectedFingerprint = (rawExpectedFingerprint ?? '').trim();
  if (!expectedFingerprint) {
    throw new Error(
      'Refusing to execute development migration/seed: EXPECTED_DEV_DB_FINGERPRINT is required and cannot be missing or blank.',
    );
  }
  if (!FINGERPRINT_PATTERN.test(expectedFingerprint)) {
    throw new Error(
      'Refusing to execute development migration/seed: EXPECTED_DEV_DB_FINGERPRINT must be exactly 12 lowercase hexadecimal characters.',
    );
  }
  if (info.endpointFingerprint !== expectedFingerprint) {
    throw new Error(
      'Database endpoint fingerprint mismatch: refusing to execute against an unverified Neon branch.',
    );
  }

  return info;
}

const DESTRUCTIVE_SQL_PATTERNS: readonly RegExp[] = [
  /\bDROP\s+TABLE\b/i,
  /\bDROP\s+SCHEMA\b/i,
  /\bDROP\s+COLUMN\b/i,
  /\bTRUNCATE\b/i,
  /\bDELETE\s+FROM\b/i,
];

/**
 * Verifies a migration SQL string contains only additive / non-destructive statements.
 */
export function isNonDestructiveSql(
  sqlText: string,
): {readonly safe: boolean; readonly matches: readonly string[]} {
  const stripped = sqlText.replace(/--.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');

  const matches: string[] = [];
  for (const pattern of DESTRUCTIVE_SQL_PATTERNS) {
    const match = stripped.match(pattern);
    if (match?.[0]) {
      matches.push(match[0]);
    }
  }
  return {safe: matches.length === 0, matches};
}
