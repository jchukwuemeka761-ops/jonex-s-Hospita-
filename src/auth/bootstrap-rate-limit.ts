import {createHmac} from 'node:crypto';
import type {SqlQueryExecutor} from './rate-limit.ts';

export type BootstrapRateLimitScope = 'bootstrap_ip' | 'bootstrap_token';

export interface BootstrapRateLimitPolicy {
  readonly scope: BootstrapRateLimitScope;
  readonly maxAttempts: number;
  readonly windowMs: number;
  readonly blockDurationMs: number;
}

/**
 * Dedicated bootstrap-specific rate-limit policies.
 * Stored in the separate `public.bootstrap_rate_limits` table so existing
 * `auth_rate_limits` rows and CHECK constraints remain completely untouched.
 */
export const BOOTSTRAP_RATE_LIMIT_POLICIES: Readonly<
  Record<BootstrapRateLimitScope, BootstrapRateLimitPolicy>
> = {
  bootstrap_ip: {
    scope: 'bootstrap_ip',
    maxAttempts: 5,
    windowMs: 15 * 60 * 1000,
    blockDurationMs: 30 * 60 * 1000,
  },
  bootstrap_token: {
    scope: 'bootstrap_token',
    maxAttempts: 5,
    windowMs: 15 * 60 * 1000,
    blockDurationMs: 30 * 60 * 1000,
  },
};

export const DEFAULT_BOOTSTRAP_RATE_LIMIT_RETENTION_MS = 24 * 60 * 60 * 1000; // 24 hours
export const MIN_BOOTSTRAP_HMAC_SECRET_LENGTH = 16;

export interface BootstrapRateLimitCheckResult {
  readonly allowed: boolean;
  readonly blockedScopes: readonly BootstrapRateLimitScope[];
  readonly retryAfterSeconds: number;
}

export interface BootstrapRateLimitDecision {
  readonly allowed: boolean;
  readonly attemptCount: number;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
  readonly windowStartedAt: Date;
  readonly blockedUntil: Date | null;
  readonly dbNow: Date;
}

export interface BootstrapRateLimiter {
  /**
   * Checks and consumes bootstrap_ip FIRST.
   * If bootstrap_ip is blocked, returns immediately WITHOUT consuming bootstrap_token.
   * Uses PostgreSQL now() for multi-instance clock consistency.
   */
  consume(
    clientIp: string,
    tokenFingerprint: string,
    hmacSecret: string,
  ): Promise<BootstrapRateLimitCheckResult>;
  /**
   * Safely deletes only expired, unblocked buckets older than retentionMs using PostgreSQL now().
   */
  pruneExpired(retentionMs?: number): Promise<number>;
}

/**
 * Computes a lowercase 64-char HMAC-SHA256 hex digest bucket key so raw IP addresses
 * and raw bootstrap tokens are never persisted in PostgreSQL.
 */
export function computeBootstrapBucketKey(
  scope: BootstrapRateLimitScope,
  identifier: string,
  hmacSecret: string,
): string {
  const secret = hmacSecret.trim();
  if (secret.length < MIN_BOOTSTRAP_HMAC_SECRET_LENGTH) {
    throw new Error(
      `Bootstrap rate-limit HMAC secret must be at least ${MIN_BOOTSTRAP_HMAC_SECRET_LENGTH} characters.`,
    );
  }
  const normalized = identifier.trim().toLowerCase() || 'unknown';
  return createHmac('sha256', secret)
    .update(`jnx-brl-v1:${scope}:${normalized}`, 'utf8')
    .digest('hex');
}

/**
 * Atomic, multi-instance-safe PostgreSQL UPSERT using database `now()` exclusively.
 * Prevents concurrent race conditions and cross-instance clock skew.
 */
export const ATOMIC_BOOTSTRAP_RATE_LIMIT_UPSERT_SQL = `
INSERT INTO "public"."bootstrap_rate_limits" (
  "bucket_key",
  "scope",
  "attempt_count",
  "window_started_at",
  "blocked_until",
  "updated_at"
)
VALUES ($1, $2, 1, now(), NULL, now())
ON CONFLICT ("bucket_key") DO UPDATE SET
  "window_started_at" = CASE
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" > now())
      THEN "public"."bootstrap_rate_limits"."window_started_at"
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" <= now())
      OR ("public"."bootstrap_rate_limits"."window_started_at" + ($3::bigint * INTERVAL '1 millisecond') <= now())
      THEN now()
    ELSE "public"."bootstrap_rate_limits"."window_started_at"
  END,
  "attempt_count" = CASE
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" > now())
      THEN "public"."bootstrap_rate_limits"."attempt_count"
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" <= now())
      OR ("public"."bootstrap_rate_limits"."window_started_at" + ($3::bigint * INTERVAL '1 millisecond') <= now())
      THEN 1
    ELSE "public"."bootstrap_rate_limits"."attempt_count" + 1
  END,
  "blocked_until" = CASE
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" > now())
      THEN "public"."bootstrap_rate_limits"."blocked_until"
    WHEN ("public"."bootstrap_rate_limits"."blocked_until" IS NOT NULL AND "public"."bootstrap_rate_limits"."blocked_until" <= now())
      OR ("public"."bootstrap_rate_limits"."window_started_at" + ($3::bigint * INTERVAL '1 millisecond') <= now())
      THEN NULL
    WHEN ("public"."bootstrap_rate_limits"."attempt_count" + 1) > $4::integer
      THEN now() + ($5::bigint * INTERVAL '1 millisecond')
    ELSE NULL
  END,
  "updated_at" = now()
RETURNING "attempt_count", "window_started_at", "blocked_until", now() AS "db_now";
`;

/**
 * Safely deletes only expired, unblocked bootstrap rate-limit buckets older than the cutoff.
 * Active windows and active blocks are never removed.
 */
export const PRUNE_EXPIRED_BOOTSTRAP_RATE_LIMITS_SQL = `
WITH deleted AS (
  DELETE FROM "public"."bootstrap_rate_limits"
  WHERE (
    ("blocked_until" IS NOT NULL AND "blocked_until" < now() - ($1::bigint * INTERVAL '1 millisecond'))
    OR (
      "blocked_until" IS NULL
      AND "window_started_at" + ($2::bigint * INTERVAL '1 millisecond') < now() - ($1::bigint * INTERVAL '1 millisecond')
    )
  )
  RETURNING "bucket_key"
)
SELECT count(*)::integer AS "deleted_count" FROM deleted;
`;

function toDate(value: unknown, fallback: Date): Date {
  if (value === null || value === undefined) {
    return fallback;
  }
  const d = value instanceof Date ? value : new Date(String(value));
  return Number.isNaN(d.getTime()) ? fallback : d;
}

/**
 * Atomically consumes a single bootstrap rate-limit bucket using PostgreSQL `now()`.
 */
export async function consumeBootstrapRateLimitBucketAtomic(
  executor: SqlQueryExecutor,
  bucketKey: string,
  policy: BootstrapRateLimitPolicy,
): Promise<BootstrapRateLimitDecision> {
  const {rows} = await executor.query(ATOMIC_BOOTSTRAP_RATE_LIMIT_UPSERT_SQL, [
    bucketKey,
    policy.scope,
    policy.windowMs,
    policy.maxAttempts,
    policy.blockDurationMs,
  ]);

  const row = rows[0];
  if (!row) {
    throw new Error('Bootstrap rate-limit upsert returned no row.');
  }

  const fallbackNow = new Date();
  const dbNow = toDate(row['db_now'], fallbackNow);
  const attemptCount = Number(row['attempt_count'] ?? 1);
  const windowStartedAt = toDate(row['window_started_at'], dbNow);
  const blockedUntil =
    row['blocked_until'] === null || row['blocked_until'] === undefined
      ? null
      : toDate(row['blocked_until'], dbNow);

  const isBlocked = blockedUntil !== null && blockedUntil.getTime() > dbNow.getTime();
  return {
    allowed: !isBlocked,
    attemptCount,
    remaining: isBlocked ? 0 : Math.max(0, policy.maxAttempts - attemptCount),
    retryAfterSeconds: isBlocked
      ? Math.max(1, Math.ceil((blockedUntil.getTime() - dbNow.getTime()) / 1000))
      : 0,
    windowStartedAt,
    blockedUntil,
    dbNow,
  };
}

/**
 * Removes expired bootstrap rate-limit buckets strictly past both their active window/block
 * and the specified retention grace period.
 */
export async function pruneExpiredBootstrapRateLimits(
  executor: SqlQueryExecutor,
  retentionMs: number = DEFAULT_BOOTSTRAP_RATE_LIMIT_RETENTION_MS,
): Promise<number> {
  if (!Number.isSafeInteger(retentionMs) || retentionMs < 0) {
    throw new Error('retentionMs must be a non-negative integer.');
  }
  const maxWindowMs = Math.max(
    BOOTSTRAP_RATE_LIMIT_POLICIES.bootstrap_ip.windowMs,
    BOOTSTRAP_RATE_LIMIT_POLICIES.bootstrap_token.windowMs,
  );
  const {rows} = await executor.query(PRUNE_EXPIRED_BOOTSTRAP_RATE_LIMITS_SQL, [
    retentionMs,
    maxWindowMs,
  ]);
  return Number(rows[0]?.['deleted_count'] ?? 0);
}

/**
 * Persistent PostgreSQL-backed bootstrap rate limiter.
 * Safe across restarts and horizontally scaled instances.
 * Never stores raw IP addresses or raw bootstrap tokens.
 * Never resets IP throttling after a successful bootstrap.
 */
export function createPostgresBootstrapRateLimiter(
  executor: SqlQueryExecutor,
): BootstrapRateLimiter {
  return {
    async consume(clientIp, tokenFingerprint, hmacSecret) {
      // 1. Check and consume bootstrap_ip FIRST.
      const ipKey = computeBootstrapBucketKey('bootstrap_ip', clientIp, hmacSecret);
      const ipDecision = await consumeBootstrapRateLimitBucketAtomic(
        executor,
        ipKey,
        BOOTSTRAP_RATE_LIMIT_POLICIES.bootstrap_ip,
      );

      // Fail fast when IP is blocked — do NOT consume or burn the token bucket.
      if (!ipDecision.allowed) {
        return {
          allowed: false,
          blockedScopes: ['bootstrap_ip'],
          retryAfterSeconds: Math.max(1, ipDecision.retryAfterSeconds),
        };
      }

      // 2. Only when IP is allowed, check and consume bootstrap_token.
      const tokenKey = computeBootstrapBucketKey('bootstrap_token', tokenFingerprint, hmacSecret);
      const tokenDecision = await consumeBootstrapRateLimitBucketAtomic(
        executor,
        tokenKey,
        BOOTSTRAP_RATE_LIMIT_POLICIES.bootstrap_token,
      );

      if (!tokenDecision.allowed) {
        return {
          allowed: false,
          blockedScopes: ['bootstrap_token'],
          retryAfterSeconds: Math.max(1, tokenDecision.retryAfterSeconds),
        };
      }

      return {
        allowed: true,
        blockedScopes: [],
        retryAfterSeconds: 0,
      };
    },

    async pruneExpired(retentionMs = DEFAULT_BOOTSTRAP_RATE_LIMIT_RETENTION_MS) {
      return pruneExpiredBootstrapRateLimits(executor, retentionMs);
    },
  };
}
