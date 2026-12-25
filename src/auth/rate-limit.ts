import {createHmac} from 'node:crypto';

export type RateLimitScope =
  | 'login_ip'
  | 'login_ip_account'
  | 'login_account'
  | 'mfa_ip'
  | 'mfa_user'
  | 'reset_ip'
  | 'reset_account';

export interface RateLimitPolicy {
  readonly scope: RateLimitScope;
  readonly maxAttempts: number;
  readonly windowMs: number;
  readonly blockDurationMs: number;
}

/**
 * Multi-dimensional rate-limit policies designed to stop brute-force/credential stuffing
 * while avoiding easy permanent denial-of-service lockouts against legitimate staff:
 * - Per-IP and per-(IP + email) limits block an attacking source without affecting the
 *   legitimate staff member signing in from a hospital workstation or other network.
 * - Global per-account threshold is intentionally higher with a SHORT temporary cooldown
 *   (never a permanent lock).
 */
export const AUTH_RATE_LIMIT_POLICIES: Readonly<Record<RateLimitScope, RateLimitPolicy>> = {
  login_ip: {
    scope: 'login_ip',
    maxAttempts: 30,
    windowMs: 15 * 60 * 1000,
    blockDurationMs: 15 * 60 * 1000,
  },
  login_ip_account: {
    scope: 'login_ip_account',
    maxAttempts: 5,
    windowMs: 15 * 60 * 1000,
    blockDurationMs: 15 * 60 * 1000,
  },
  login_account: {
    scope: 'login_account',
    maxAttempts: 20,
    windowMs: 15 * 60 * 1000,
    blockDurationMs: 5 * 60 * 1000, // Short cooldown only — prevents permanent DoS lockout
  },
  mfa_ip: {
    scope: 'mfa_ip',
    maxAttempts: 20,
    windowMs: 10 * 60 * 1000,
    blockDurationMs: 10 * 60 * 1000,
  },
  mfa_user: {
    scope: 'mfa_user',
    maxAttempts: 6,
    windowMs: 10 * 60 * 1000,
    blockDurationMs: 5 * 60 * 1000,
  },
  reset_ip: {
    scope: 'reset_ip',
    maxAttempts: 10,
    windowMs: 60 * 60 * 1000,
    blockDurationMs: 30 * 60 * 1000,
  },
  reset_account: {
    scope: 'reset_account',
    maxAttempts: 3,
    windowMs: 60 * 60 * 1000,
    blockDurationMs: 30 * 60 * 1000,
  },
};

export interface RateLimitStateRow {
  readonly attemptCount: number;
  readonly windowStartedAt: Date;
  readonly blockedUntil: Date | null;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly attemptCount: number;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
  readonly windowStartedAt: Date;
  readonly blockedUntil: Date | null;
}

export interface SqlQueryExecutor {
  query(text: string, values?: readonly unknown[]): Promise<{readonly rows: ReadonlyArray<Record<string, unknown>>}>;
}

/**
 * Normalizes an email address consistently for uniqueness checks and rate-limit keying.
 */
export function normalizeEmail(rawEmail: string): string {
  return rawEmail.trim().toLowerCase();
}

/**
 * Preflight helper detecting case-insensitive duplicate email addresses
 * without modifying, merging, or deleting any records.
 */
export function findCaseInsensitiveEmailDuplicates(
  emails: readonly string[],
): readonly {readonly normalizedEmail: string; readonly count: number}[] {
  const counts = new Map<string, number>();
  for (const email of emails) {
    const normalized = normalizeEmail(email);
    if (!normalized) {
      continue;
    }
    counts.set(normalized, (counts.get(normalized) ?? 0) + 1);
  }
  const duplicates: Array<{normalizedEmail: string; count: number}> = [];
  for (const [normalizedEmail, count] of counts.entries()) {
    if (count > 1) {
      duplicates.push({normalizedEmail, count});
    }
  }
  return duplicates.sort((a, b) => a.normalizedEmail.localeCompare(b.normalizedEmail));
}

/**
 * Computes a keyed HMAC-SHA256 bucket key so raw IPs and staff emails are never stored
 * in the auth_rate_limits table.
 */
export function buildRateLimitBucketKey(
  scope: RateLimitScope,
  identifier: string,
  hmacSecret: string,
): string {
  const secret = hmacSecret.trim();
  if (secret.length < 16) {
    throw new Error('Rate-limit HMAC secret must be at least 16 characters.');
  }
  const normalizedId = identifier.trim().toLowerCase();
  if (!normalizedId) {
    throw new Error('Rate-limit identifier cannot be empty.');
  }
  return createHmac('sha256', secret)
    .update(`jnx-rl-v1:${scope}:${normalizedId}`, 'utf8')
    .digest('hex');
}

/**
 * Builds the scoped bucket keys checked during login throttling.
 */
export function buildLoginRateLimitKeys(
  clientIp: string,
  email: string,
  hmacSecret: string,
): {
  readonly ipKey: string;
  readonly ipAccountKey: string;
  readonly accountKey: string;
} {
  const normalizedIp = clientIp.trim().toLowerCase() || 'unknown';
  const normalizedEmail = normalizeEmail(email) || 'unknown';
  return {
    ipKey: buildRateLimitBucketKey('login_ip', normalizedIp, hmacSecret),
    ipAccountKey: buildRateLimitBucketKey(
      'login_ip_account',
      `${normalizedIp}|${normalizedEmail}`,
      hmacSecret,
    ),
    accountKey: buildRateLimitBucketKey('login_account', normalizedEmail, hmacSecret),
  };
}

/**
 * Pure state-transition evaluator mirroring the atomic PostgreSQL UPSERT logic.
 * Allows deterministic unit testing of window resets, throttling, and temporary cooldowns.
 */
export function evaluateRateLimitTransition(
  current: RateLimitStateRow | null,
  policy: RateLimitPolicy,
  now: Date = new Date(),
): RateLimitDecision {
  const nowMs = now.getTime();

  // Active temporary block check
  if (current?.blockedUntil && current.blockedUntil.getTime() > nowMs) {
    const retryAfterSeconds = Math.max(1, Math.ceil((current.blockedUntil.getTime() - nowMs) / 1000));
    return {
      allowed: false,
      attemptCount: current.attemptCount,
      remaining: 0,
      retryAfterSeconds,
      windowStartedAt: current.windowStartedAt,
      blockedUntil: current.blockedUntil,
    };
  }

  // Start a fresh window if no prior record exists, previous window expired, or prior block elapsed
  const windowExpired =
    !current ||
    nowMs - current.windowStartedAt.getTime() >= policy.windowMs ||
    (current.blockedUntil !== null && current.blockedUntil.getTime() <= nowMs);

  const windowStartedAt = windowExpired ? now : current.windowStartedAt;
  const attemptCount = windowExpired ? 1 : current.attemptCount + 1;

  if (attemptCount > policy.maxAttempts) {
    const blockedUntil = new Date(nowMs + policy.blockDurationMs);
    return {
      allowed: false,
      attemptCount,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil(policy.blockDurationMs / 1000)),
      windowStartedAt,
      blockedUntil,
    };
  }

  return {
    allowed: true,
    attemptCount,
    remaining: Math.max(0, policy.maxAttempts - attemptCount),
    retryAfterSeconds: 0,
    windowStartedAt,
    blockedUntil: null,
  };
}

/**
 * Atomic, multi-instance-safe PostgreSQL UPSERT statement for durable rate limiting.
 * Prevents concurrent race conditions across horizontally scaled server instances.
 */
export const ATOMIC_RATE_LIMIT_UPSERT_SQL = `
INSERT INTO "public"."auth_rate_limits" (
  "bucket_key",
  "scope",
  "attempt_count",
  "window_started_at",
  "blocked_until",
  "updated_at"
)
VALUES ($1, $2, 1, $3::timestamptz, NULL, $3::timestamptz)
ON CONFLICT ("bucket_key") DO UPDATE SET
  "window_started_at" = CASE
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" > $3::timestamptz)
      THEN "public"."auth_rate_limits"."window_started_at"
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" <= $3::timestamptz)
      OR ("public"."auth_rate_limits"."window_started_at" + ($4::bigint * INTERVAL '1 millisecond') <= $3::timestamptz)
      THEN $3::timestamptz
    ELSE "public"."auth_rate_limits"."window_started_at"
  END,
  "attempt_count" = CASE
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" > $3::timestamptz)
      THEN "public"."auth_rate_limits"."attempt_count"
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" <= $3::timestamptz)
      OR ("public"."auth_rate_limits"."window_started_at" + ($4::bigint * INTERVAL '1 millisecond') <= $3::timestamptz)
      THEN 1
    ELSE "public"."auth_rate_limits"."attempt_count" + 1
  END,
  "blocked_until" = CASE
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" > $3::timestamptz)
      THEN "public"."auth_rate_limits"."blocked_until"
    WHEN ("public"."auth_rate_limits"."blocked_until" IS NOT NULL AND "public"."auth_rate_limits"."blocked_until" <= $3::timestamptz)
      OR ("public"."auth_rate_limits"."window_started_at" + ($4::bigint * INTERVAL '1 millisecond') <= $3::timestamptz)
      THEN NULL
    WHEN ("public"."auth_rate_limits"."attempt_count" + 1) > $5::integer
      THEN $3::timestamptz + ($6::bigint * INTERVAL '1 millisecond')
    ELSE NULL
  END,
  "updated_at" = $3::timestamptz
RETURNING "attempt_count", "window_started_at", "blocked_until";
`;

/**
 * Atomically records an attempt in PostgreSQL and returns whether the request is allowed.
 * Parameterized completely — never interpolates user input.
 */
export async function consumeRateLimitAtomic(
  executor: SqlQueryExecutor,
  bucketKey: string,
  policy: RateLimitPolicy,
  now: Date = new Date(),
): Promise<RateLimitDecision> {
  const {rows} = await executor.query(ATOMIC_RATE_LIMIT_UPSERT_SQL, [
    bucketKey,
    policy.scope,
    now.toISOString(),
    policy.windowMs,
    policy.maxAttempts,
    policy.blockDurationMs,
  ]);

  const row = rows[0];
  const attemptCount = Number(row?.['attempt_count'] ?? 1);
  const windowStartedAt = row?.['window_started_at']
    ? new Date(String(row['window_started_at']))
    : now;
  const blockedUntil = row?.['blocked_until'] ? new Date(String(row['blocked_until'])) : null;

  const isBlocked = blockedUntil !== null && blockedUntil.getTime() > now.getTime();
  return {
    allowed: !isBlocked,
    attemptCount,
    remaining: isBlocked ? 0 : Math.max(0, policy.maxAttempts - attemptCount),
    retryAfterSeconds: isBlocked
      ? Math.max(1, Math.ceil((blockedUntil.getTime() - now.getTime()) / 1000))
      : 0,
    windowStartedAt,
    blockedUntil,
  };
}

/**
 * Resets a rate-limit bucket (e.g., clearing login_ip_account after a successful login).
 */
export async function resetRateLimitBucket(
  executor: SqlQueryExecutor,
  bucketKey: string,
): Promise<void> {
  await executor.query('DELETE FROM "public"."auth_rate_limits" WHERE "bucket_key" = $1;', [
    bucketKey,
  ]);
}
